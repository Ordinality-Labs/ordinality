use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::https_pool::is_stale_io_error;
use crate::post_https_json;

fn read_http_request<R: Read>(tls: &mut R) -> String {
    let mut req_bytes = Vec::new();
    let mut req_buf = [0u8; 1024];
    loop {
        let n = tls.read(&mut req_buf).unwrap();
        assert!(n > 0);
        req_bytes.extend_from_slice(&req_buf[..n]);
        if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&req_bytes[..pos]).unwrap();
            let cl = head
                .lines()
                .skip(1)
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if req_bytes.len() >= pos + 4 + cl {
                return String::from_utf8(req_bytes).unwrap();
            }
        }
    }
}

#[test]
fn stale_io_error_predicate_recognizes_windows_connection_aborted() {
    use std::io::ErrorKind;

    for kind in [
        ErrorKind::UnexpectedEof,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
    ] {
        assert!(
            is_stale_io_error(kind),
            "expected {kind:?} to be treated as a retryable stale socket error"
        );
    }

    for kind in [
        ErrorKind::TimedOut,
        ErrorKind::WouldBlock,
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidData,
    ] {
        assert!(
            !is_stale_io_error(kind),
            "expected {kind:?} not to be treated as a stale socket error"
        );
    }
}

#[test]
fn https_client_reuses_pooled_tls13_stream_handles_chunked_and_retries_stale_socket() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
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
                .map_err(|_| rcgen::Error::RingUnspecified)
        }
    }

    let ca_key = TestKey::new();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-https-pool-ca");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[11]));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();

    let srv_key = TestKey::new();
    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    srv_params.serial_number = Some(SerialNumber::from_slice(&[12]));
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.pkcs8)),
            )
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);

    let server_handle = thread::spawn(move || {
        {
            let (stream, _) = listener.accept().unwrap();
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            for idx in 0..2 {
                let req_str = read_http_request(&mut tls);
                assert!(
                    req_str
                        .to_ascii_lowercase()
                        .contains("connection: keep-alive"),
                    "expected Connection: keep-alive header, got: {req_str}"
                );
                if idx == 0 {
                    let body = b"{\"step\":1}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                    tls.write_all(body).unwrap();
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n6\r\n{\"step\r\n4\r\n\":2}\r\n0\r\n\r\n";
                    tls.write_all(resp.as_bytes()).unwrap();
                }
                tls.flush().unwrap();
            }
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tls.get_ref().shutdown(std::net::Shutdown::Both);
        }

        {
            let (stream, _) = listener.accept().unwrap();
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            let _ = read_http_request(&mut tls);
            let body = b"{\"step\":3}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).unwrap();
            tls.write_all(body).unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });

    let url = format!("https://127.0.0.1:{port}/v1/oidc/exchange");
    let r1 = post_https_json(
        &url,
        b"{}",
        Some(&ca_der),
        None,
        Duration::from_secs(5),
        65536,
    )
    .expect("first pooled request");
    assert_eq!(r1, br#"{"step":1}"#);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let r2 = post_https_json(
        &url,
        b"{}",
        Some(&ca_der),
        None,
        Duration::from_secs(5),
        65536,
    )
    .expect("second pooled chunked request");
    assert_eq!(r2, br#"{"step":2}"#);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "second request must reuse the pooled TLS 1.3 connection"
    );

    thread::sleep(Duration::from_millis(30));

    let r3 = post_https_json(
        &url,
        b"{}",
        Some(&ca_der),
        None,
        Duration::from_secs(5),
        65536,
    )
    .expect("third request must recover from stale pooled socket");
    assert_eq!(r3, br#"{"step":3}"#);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "stale pooled socket must trigger exactly one fresh reconnect"
    );

    server_handle.join().unwrap();
}

#[test]
fn https_client_chunked_extensions_trailers_pipelined_bytes_and_size_cap() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
    use pqvcs_hosted_net::TransportError;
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
                .map_err(|_| rcgen::Error::RingUnspecified)
        }
    }

    let ca_key = TestKey::new();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-https-chunked-ca");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[21]));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();

    let srv_key = TestKey::new();
    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    srv_params.serial_number = Some(SerialNumber::from_slice(&[22]));
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.pkcs8)),
            )
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);

    let server_handle = thread::spawn(move || {
        // Connection 1: clean chunked with extensions+trailers (reusable), then
        // chunked with trailing pipelined bytes (must NOT be reused).
        {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);

            let _ = read_http_request(&mut tls);
            tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n3;ext=1\r\n{\"a")
                .unwrap();
            tls.flush().unwrap();
            tls.write_all(b"\r\n4\r\n\":1}\r\n0\r\nX-Trailer: yes\r\n\r\n")
                .unwrap();
            tls.flush().unwrap();

            let _ = read_http_request(&mut tls);
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\n{}\r\n0\r\n\r\nEXTRA",
            )
            .unwrap();
            tls.flush().unwrap();
            let mut eof_buf = [0u8; 16];
            let _ = tls.read(&mut eof_buf);
        }

        // Connection 2: oversized chunked response exceeding max_bytes.
        {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            let _ = read_http_request(&mut tls);
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
            )
            .unwrap();
            tls.flush().unwrap();
            let mut eof_buf = [0u8; 16];
            let _ = tls.read(&mut eof_buf);
        }
    });

    let url = format!("https://127.0.0.1:{port}/v1/chunked");
    let r1 = post_https_json(&url, b"{}", Some(&ca_der), None, Duration::from_secs(5), 64)
        .expect("chunked with extensions and trailers");
    assert_eq!(r1, br#"{"a":1}"#);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let r2 = post_https_json(&url, b"{}", Some(&ca_der), None, Duration::from_secs(5), 64)
        .expect("chunked with trailing pipelined bytes");
    assert_eq!(r2, b"{}");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "clean chunked response must reuse pooled connection"
    );

    let err = post_https_json(&url, b"{}", Some(&ca_der), None, Duration::from_secs(5), 8)
        .expect_err("oversized chunked response must fail with FrameTooLarge");
    assert_eq!(err, TransportError::FrameTooLarge);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "pipelined trailing bytes must prevent connection reuse"
    );

    server_handle.join().unwrap();
}
