//! Repeatable loopback benchmark comparing unpooled vs pooled mTLS 1.3 RPCs.
//!
//! Run with:
//! `cargo run --release -p pqvcs-hosted-net --features bench-examples --example keep_alive_bench`

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use pqvcs_hosted_net::tls::{
    cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsOperatorClient, TlsServiceConfig,
    TlsServiceListener, TlsTrust,
};
use pqvcs_hosted_net::{
    CancellationToken, ClientPoolConfig, Deadline, HelloVersion, HostedRequest, HostedResponse,
    HostedScope, HostedTransport, OperatorTransport, PeerCredential, PeerRole, ServiceConfig,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};

const SERVICE: &str = "service.bench.local";
const CLIENT: &str = "client.bench.local";
const OPERATOR: &str = "operator.bench.local";
const RPC_COUNT: usize = 100;

struct BenchKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl BenchKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("pkcs8");
        let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8_doc.as_ref()).expect("keypair");
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        }
    }
}

impl PublicKeyData for BenchKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for BenchKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = SystemRandom::new();
        self.key_pair
            .sign(&rng, msg)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

fn mint_leaf(
    issuer: &Issuer<'_, &BenchKey>,
    identity: &str,
    serial: u8,
    eku: ExtendedKeyUsagePurpose,
) -> (TlsIdentityMaterial, [u8; 48]) {
    let key = BenchKey::generate();
    let mut params = CertificateParams::new(vec![identity.to_string()]).expect("params");
    params.distinguished_name.push(DnType::CommonName, identity);
    params.serial_number = Some(SerialNumber::from_slice(&[serial]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    let cert = params.signed_by(&key, issuer).expect("sign cert");
    let der = cert.der().to_vec();
    let digest = cert_digest(&der);
    (TlsIdentityMaterial::from_der(vec![der], key.pkcs8), digest)
}

fn percentile_us(sorted: &[u128], numerator: usize, denominator: usize) -> u128 {
    let idx = (sorted.len().saturating_sub(1) * numerator) / denominator;
    sorted[idx]
}

fn measure_upstream_wire_bytes(
    upstream_addr: SocketAddr,
    client_cred: PeerCredential,
    client_mat: &TlsIdentityMaterial,
    trust: TlsTrust,
    scope: &HostedScope,
    payload_bytes: usize,
    rpcs: usize,
) -> u64 {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).expect("proxy bind");
    let proxy_addr = proxy.local_addr().expect("proxy addr");
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let tx_counter = Arc::clone(&tx_bytes);
    let forwarder = std::thread::spawn(move || {
        let (mut client_side, _) = proxy.accept().expect("proxy accept");
        let mut server_side = TcpStream::connect(upstream_addr).expect("proxy connect");
        let _ = client_side.set_nodelay(true);
        let _ = server_side.set_nodelay(true);
        let mut c_read = client_side.try_clone().expect("clone c_read");
        let mut s_write = server_side.try_clone().expect("clone s_write");
        let tx = Arc::clone(&tx_counter);
        let c2s = std::thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match c_read.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        tx.fetch_add(n as u64, Ordering::Relaxed);
                        if s_write.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = s_write.shutdown(std::net::Shutdown::Write);
        });
        let mut buf = [0u8; 32 * 1024];
        loop {
            match server_side.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if client_side.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = client_side.shutdown(std::net::Shutdown::Write);
        let _ = c2s.join();
    });

    let client = TlsClient::new(proxy_addr, client_cred, client_mat, trust, SERVICE)
        .expect("proxy client")
        .with_hello_version(HelloVersion::V2);
    // Warm up the TLS handshake on the pooled connection so handshake bytes are excluded.
    let warmup = HostedRequest {
        scope: scope.clone(),
        operation: "status".into(),
        request_id: b"wire-warmup".to_vec(),
        expected_revision: 0,
        payload: b"w".to_vec(),
    };
    let resp = client
        .exchange(
            warmup,
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .expect("warmup");
    assert_eq!(resp.outcome, "host-accepted");

    let before = tx_bytes.load(Ordering::Relaxed);
    let payload = vec![0xA5u8; payload_bytes];
    for idx in 0..rpcs {
        let req = HostedRequest {
            scope: scope.clone(),
            operation: "status".into(),
            request_id: format!("wire-{payload_bytes}-{idx}").into_bytes(),
            expected_revision: 0,
            payload: payload.clone(),
        };
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("wire exchange");
        assert_eq!(resp.outcome, "host-accepted");
    }
    let after = tx_bytes.load(Ordering::Relaxed);
    drop(client);
    forwarder.join().expect("forwarder");
    (after - before) / (rpcs as u64)
}

#[allow(clippy::too_many_arguments)]
fn run_large_payload_bench(
    label: &str,
    addr: SocketAddr,
    listener: &TlsServiceListener<
        impl Fn(PeerRole, HostedRequest) -> Result<HostedResponse, pqvcs_hosted_net::TransportError>
            + Send
            + Sync
            + 'static,
    >,
    client: &TlsClient,
    client_cred: PeerCredential,
    client_mat: &TlsIdentityMaterial,
    trust: TlsTrust,
    scope: &HostedScope,
    payload_bytes: usize,
    rpcs: usize,
) {
    let before_conns = listener.accepted_connections();
    let payload = vec![0x5Au8; payload_bytes];
    let mut latencies_us = Vec::with_capacity(rpcs);
    let wall_start = Instant::now();
    for idx in 0..rpcs {
        let req = HostedRequest {
            scope: scope.clone(),
            operation: "status".into(),
            request_id: format!("{label}-{idx}").into_bytes(),
            expected_revision: 0,
            payload: payload.clone(),
        };
        let t0 = Instant::now();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("large exchange");
        assert_eq!(resp.outcome, "host-accepted");
        latencies_us.push(t0.elapsed().as_micros());
    }
    let wall = wall_start.elapsed();
    let handshakes = listener.accepted_connections() - before_conns;
    latencies_us.sort_unstable();
    let p50 = percentile_us(&latencies_us, 50, 100);
    let p95 = percentile_us(&latencies_us, 95, 100);
    let rpcs_per_sec = (rpcs as f64) / wall.as_secs_f64();
    let mib_per_sec = ((rpcs * payload_bytes) as f64) / (1024.0 * 1024.0) / wall.as_secs_f64();
    let upstream_wire_bytes = measure_upstream_wire_bytes(
        addr,
        client_cred,
        client_mat,
        trust,
        scope,
        payload_bytes,
        10,
    );
    println!(
        "{label:<28} rpcs={rpcs:<3} handshakes={handshakes:<3} wall={:>7.2}ms p50={:>6}us p95={:>6}us thr={:>7.1} rpc/s ({:>6.1} MiB/s) tx_wire={upstream_wire_bytes} B/rpc",
        wall.as_secs_f64() * 1_000.0,
        p50,
        p95,
        rpcs_per_sec,
        mib_per_sec,
    );
}

fn run_client_bench(
    label: &str,
    addr: SocketAddr,
    listener: &TlsServiceListener<
        impl Fn(PeerRole, HostedRequest) -> Result<HostedResponse, pqvcs_hosted_net::TransportError>
            + Send
            + Sync
            + 'static,
    >,
    client: &TlsClient,
    scope: &HostedScope,
) -> (Duration, u128, u128, usize) {
    let before_conns = listener.accepted_connections();
    let mut latencies_us = Vec::with_capacity(RPC_COUNT);
    let wall_start = Instant::now();
    for idx in 0..RPC_COUNT {
        let req = HostedRequest {
            scope: scope.clone(),
            operation: "status".into(),
            request_id: format!("{label}-{idx}").into_bytes(),
            expected_revision: 0,
            payload: b"bench-payload".to_vec(),
        };
        let t0 = Instant::now();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("exchange");
        assert_eq!(resp.outcome, "host-accepted");
        latencies_us.push(t0.elapsed().as_micros());
    }
    let wall = wall_start.elapsed();
    let handshakes = listener.accepted_connections() - before_conns;
    latencies_us.sort_unstable();
    let p50 = percentile_us(&latencies_us, 50, 100);
    let p95 = percentile_us(&latencies_us, 95, 100);
    println!(
        "{label:<28} rpcs={RPC_COUNT} handshakes={handshakes:<3} wall={:>7.2}ms p50={:>6}us p95={:>6}us",
        wall.as_secs_f64() * 1_000.0,
        p50,
        p95
    );
    let _ = addr;
    (wall, p50, p95, handshakes)
}

fn run_operator_bench(
    label: &str,
    listener: &TlsServiceListener<
        impl Fn(PeerRole, HostedRequest) -> Result<HostedResponse, pqvcs_hosted_net::TransportError>
            + Send
            + Sync
            + 'static,
    >,
    operator: &TlsOperatorClient,
    scope: &HostedScope,
) -> (Duration, u128, u128, usize) {
    let before_conns = listener.accepted_connections();
    let mut latencies_us = Vec::with_capacity(RPC_COUNT);
    let wall_start = Instant::now();
    for idx in 0..RPC_COUNT {
        let req = HostedRequest {
            scope: scope.clone(),
            operation: "witness-status".into(),
            request_id: format!("{label}-{idx}").into_bytes(),
            expected_revision: 0,
            payload: b"bench-payload".to_vec(),
        };
        let t0 = Instant::now();
        let resp = operator
            .exchange_operator(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("exchange_operator");
        assert_eq!(resp.outcome, "host-accepted");
        latencies_us.push(t0.elapsed().as_micros());
    }
    let wall = wall_start.elapsed();
    let handshakes = listener.accepted_connections() - before_conns;
    latencies_us.sort_unstable();
    let p50 = percentile_us(&latencies_us, 50, 100);
    let p95 = percentile_us(&latencies_us, 95, 100);
    println!(
        "{label:<28} rpcs={RPC_COUNT} handshakes={handshakes:<3} wall={:>7.2}ms p50={:>6}us p95={:>6}us",
        wall.as_secs_f64() * 1_000.0,
        p50,
        p95
    );
    (wall, p50, p95, handshakes)
}

fn main() {
    let ca_key = BenchKey::generate();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "bench-ca");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[1]));
    ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let (service_mat, service_digest) =
        mint_leaf(&issuer, SERVICE, 2, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_mat, client_digest) =
        mint_leaf(&issuer, CLIENT, 3, ExtendedKeyUsagePurpose::ClientAuth);
    let (operator_mat, operator_digest) =
        mint_leaf(&issuer, OPERATOR, 4, ExtendedKeyUsagePurpose::ClientAuth);

    let mut pins = BTreeMap::new();
    pins.insert(
        SERVICE.to_string(),
        PeerPin {
            role: PeerRole::Operator,
            leaf_digests: BTreeSet::from([service_digest]),
        },
    );
    pins.insert(
        CLIENT.to_string(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([client_digest]),
        },
    );
    pins.insert(
        OPERATOR.to_string(),
        PeerPin {
            role: PeerRole::Operator,
            leaf_digests: BTreeSet::from([operator_digest]),
        },
    );
    let trust = TlsTrust {
        root_certs_der: vec![ca_cert.der().to_vec()],
        pins,
        revoked_leaf_digests: BTreeSet::new(),
    };

    let client_cred =
        PeerCredential::client(CLIENT, b"bench-peer-secret-32-bytes-long!!!".to_vec());
    let operator_cred =
        PeerCredential::operator(OPERATOR, b"bench-peer-secret-32-bytes-long!!!".to_vec());
    let listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: service_mat,
                trust: trust.clone(),
                framed: ServiceConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    challenge_lifetime: Duration::from_secs(30),
                    service_identity: SERVICE.into(),
                    peers: vec![client_cred.clone(), operator_cred.clone()],
                },
            },
            |_role: PeerRole, req: HostedRequest| {
                HostedResponse::accepted(req.request_id, b"ok".to_vec())
            },
        )
        .expect("bind"),
    );
    let addr = listener.local_addr().expect("addr");
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

    let scope = HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "bench").expect("scope");

    let unpooled_client = TlsClient::new(
        addr,
        client_cred.clone(),
        &client_mat,
        trust.clone(),
        SERVICE,
    )
    .expect("client")
    .with_pool_config(ClientPoolConfig::disabled());
    let pooled_client = TlsClient::new(
        addr,
        client_cred.clone(),
        &client_mat,
        trust.clone(),
        SERVICE,
    )
    .expect("client");

    let (_, _, _, unpooled_hs) = run_client_bench(
        "TlsClient (unpooled)",
        addr,
        &listener,
        &unpooled_client,
        &scope,
    );
    let (_, _, _, pooled_hs) = run_client_bench(
        "TlsClient (pooled)",
        addr,
        &listener,
        &pooled_client,
        &scope,
    );
    assert_eq!(unpooled_hs, RPC_COUNT);
    assert_eq!(pooled_hs, 1);

    run_large_payload_bench(
        "TlsClient (pooled 64KiB)",
        addr,
        &listener,
        &pooled_client,
        client_cred.clone(),
        &client_mat,
        trust.clone(),
        &scope,
        64 * 1024,
        100,
    );
    run_large_payload_bench(
        "TlsClient (pooled 512KiB)",
        addr,
        &listener,
        &pooled_client,
        client_cred,
        &client_mat,
        trust.clone(),
        &scope,
        512 * 1024,
        100,
    );

    let unpooled_op = TlsOperatorClient::new(
        TlsClient::new(
            addr,
            operator_cred.clone(),
            &operator_mat,
            trust.clone(),
            SERVICE,
        )
        .expect("op")
        .with_pool_config(ClientPoolConfig::disabled()),
    )
    .expect("op");
    let pooled_op = TlsOperatorClient::new(
        TlsClient::new(addr, operator_cred, &operator_mat, trust, SERVICE).expect("op"),
    )
    .expect("op");

    let (_, _, _, unpooled_op_hs) = run_operator_bench(
        "TlsOperatorClient (unpooled)",
        &listener,
        &unpooled_op,
        &scope,
    );
    let (_, _, _, pooled_op_hs) =
        run_operator_bench("TlsOperatorClient (pooled)", &listener, &pooled_op, &scope);
    assert_eq!(unpooled_op_hs, RPC_COUNT);
    assert_eq!(pooled_op_hs, 1);

    drop((unpooled_client, pooled_client, unpooled_op, pooled_op));
    cancel.cancel();
    server.join().expect("join").expect("serve_until");
}
