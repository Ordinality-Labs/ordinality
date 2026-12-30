use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use pqvcs_hosted_client::{fetch_https_bundle, post_https_json};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

struct TestKey {
    kp: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl TestKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        Self {
            kp,
            pub_bytes,
            pkcs8: doc.as_ref().to_vec(),
        }
    }
}

impl PublicKeyData for TestKey {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.kp
            .sign(&SystemRandom::new(), msg)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

fn generate_test_ca_and_server() -> (Vec<u8>, Arc<ServerConfig>) {
    let ca_key = TestKey::new();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "KeepAlive Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().as_ref().to_vec();

    let srv_key = TestKey::new();
    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    srv_params.serial_number = Some(SerialNumber::from(77u64));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_cert.der().as_ref().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.pkcs8)),
            )
            .unwrap(),
    );
    (ca_der, server_cfg)
}

#[test]
fn hosted_transport_reuses_pooled_tls13_stream_handles_chunked_close_and_stale_recovery() {
    let (ca_der, server_cfg) = generate_test_ca_and_server();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let force_close_idle = Arc::new(AtomicBool::new(false));

    let accepted_bg = Arc::clone(&accepted);
    let stop_bg = Arc::clone(&stop);
    let force_close_bg = Arc::clone(&force_close_idle);

    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            };
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);

            loop {
                if stop_bg.load(Ordering::SeqCst) || force_close_bg.swap(false, Ordering::SeqCst) {
                    let _ = tls.get_ref().shutdown(Shutdown::Both);
                    break;
                }
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let mut got_req = false;
                loop {
                    if stop_bg.load(Ordering::SeqCst)
                        || force_close_bg.swap(false, Ordering::SeqCst)
                    {
                        break;
                    }
                    match tls.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = std::str::from_utf8(&req[..pos]).unwrap_or("");
                                let cl = head
                                    .lines()
                                    .skip(1)
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().unwrap_or(0))
                                    })
                                    .unwrap_or(0);
                                if req.len() >= pos + 4 + cl {
                                    got_req = true;
                                    break;
                                }
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                if !got_req {
                    let _ = tls.get_ref().shutdown(Shutdown::Both);
                    break;
                }
                let text = String::from_utf8_lossy(&req);
                let path = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/chunked" {
                    let resp = "HTTP/1.1 200 OK\r\n\
                                Transfer-Encoding: chunked\r\n\
                                Connection: keep-alive\r\n\r\n\
                                5\r\nhello\r\n\
                                6\r\n world\r\n\
                                0\r\n\r\n";
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        break;
                    }
                } else if path == "/close" {
                    let resp = "HTTP/1.1 200 OK\r\n\
                                Content-Length: 4\r\n\
                                Connection: close\r\n\r\n\
                                done";
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                    let _ = tls.get_ref().shutdown(Shutdown::Both);
                    break;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\n\
                                Content-Length: 2\r\n\
                                Connection: keep-alive\r\n\r\n\
                                ok";
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        break;
                    }
                }
            }
        }
    });

    // 1. 15 sequential calls (GET + POST + chunked) must reuse 1 TCP + TLS 1.3 connection.
    for _ in 0..10 {
        let body = fetch_https_bundle(
            &format!("https://{addr}/bundle"),
            Some(&ca_der),
            Duration::from_secs(5),
            65536,
        )
        .expect("pooled GET");
        assert_eq!(body, b"ok");
    }
    for _ in 0..3 {
        let body = post_https_json(
            &format!("https://{addr}/exchange"),
            b"{\"id_token\":\"abc\"}",
            Some(&ca_der),
            None,
            Duration::from_secs(5),
            65536,
        )
        .expect("pooled POST");
        assert_eq!(body, b"ok");
    }
    let chunked = fetch_https_bundle(
        &format!("https://{addr}/chunked"),
        Some(&ca_der),
        Duration::from_secs(5),
        65536,
    )
    .expect("pooled chunked GET");
    assert_eq!(chunked, b"hello world");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "all 14 keep-alive requests must reuse a single TLS 1.3 connection"
    );

    // 2. Server closes idle pooled connection -> next request recovers transparently.
    force_close_idle.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(120));
    let recovered = fetch_https_bundle(
        &format!("https://{addr}/bundle"),
        Some(&ca_der),
        Duration::from_secs(5),
        65536,
    )
    .expect("must recover transparently from server-closed idle socket");
    assert_eq!(recovered, b"ok");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // 3. Server replies with Connection: close -> client discards socket and reconnects on next call.
    let closed = fetch_https_bundle(
        &format!("https://{addr}/close"),
        Some(&ca_der),
        Duration::from_secs(5),
        65536,
    )
    .expect("Connection: close response");
    assert_eq!(closed, b"done");
    let after_close = fetch_https_bundle(
        &format!("https://{addr}/bundle"),
        Some(&ca_der),
        Duration::from_secs(5),
        65536,
    )
    .expect("fresh connection after Connection: close");
    assert_eq!(after_close, b"ok");
    assert_eq!(accepted.load(Ordering::SeqCst), 3);

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}
