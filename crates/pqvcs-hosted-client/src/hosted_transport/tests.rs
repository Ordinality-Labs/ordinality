use super::{
    default_provider, fetch_https_bundle, Arc, ClientCredentials, ClientTransportProfile, Duration,
    HostedClient, HostedRequest, LocalEnrollmentPin, TransferKind, TransportError,
};
use pqvcs_hosted_net::HostedScope;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
    HostedScope as EnrollmentScope, RetentionTerms, TransferChoices,
};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

fn pin() -> LocalEnrollmentPin {
    let identity = HostedRepositoryIdentity::new(
        [2; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .unwrap();
    let preview = EnrollmentPreview::new(
        EnrollmentScope::new(
            [1; 16],
            identity,
            [3; 16],
            [4; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap(),
        [5; 48],
        BTreeSet::from([HostedGrant::EnrolledReader]),
        TransferChoices::none().with(TransferKind::PolicyDistribution),
        BTreeSet::from([EvidenceClass::PolicyReleases]),
        RetentionTerms {
            retention_ms: 10,
            cancellation_export_ms: 5,
        },
        [6; 48],
    )
    .unwrap();
    let digest = preview.digest().unwrap();
    LocalEnrollmentPin::approve(preview, digest).unwrap()
}

fn request() -> HostedRequest {
    HostedRequest {
        scope: HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap(),
        operation: "status".into(),
        request_id: b"r1".to_vec(),
        expected_revision: 0,
        payload: Vec::new(),
    }
}

#[test]
fn disabled_sync_is_refused_before_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let stop = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while stop_bg.load(Ordering::SeqCst) == 0 {
            if listener.accept().is_ok() {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(2));
        }
    });

    let mut pin = pin();
    pin.disable_sync();
    let client = HostedClient::new(
        addr,
        "client",
        b"test-peer-secret-32-bytes-long!!!!".to_vec(),
    );
    assert_eq!(
        client
            .exchange_permitted(
                &pin,
                TransferKind::PolicyDistribution,
                request(),
                Duration::from_millis(50),
            )
            .unwrap_err(),
        TransportError::SyncDisabled
    );

    stop.store(1, Ordering::SeqCst);
    let _ = handle.join();
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "SyncDisabled must refuse before opening any TCP socket"
    );
}

#[test]
fn transport_profile_and_credentials_round_trip() {
    let profile = ClientTransportProfile {
        endpoint: "127.0.0.1:8443".to_owned(),
        service_identity: "appliance.ordinality.local".to_owned(),
        ca_cert_der: vec![0x30, 0x82, 0x01, 0x0a],
        service_leaf_digest: [0xab; 48],
        credentials_path: Some("/etc/ord/client.conf".to_owned()),
    };
    let encoded = profile.encode_text();
    assert_eq!(
        ClientTransportProfile::decode_text(&encoded).unwrap(),
        profile
    );

    let creds = ClientCredentials {
        identity: "developer-client".to_owned(),
        peer_secret: vec![0x42; 32],
        cert_chain_der: vec![vec![0x30, 0x01], vec![0x30, 0x02]],
        private_key_pkcs8_der: vec![0x30, 0x03, 0x04],
    };
    let creds_encoded = creds.encode_text();
    assert_eq!(
        ClientCredentials::decode_text(&creds_encoded).unwrap(),
        creds
    );

    // Optional `expires_at_ms` metadata appended by `ord hosted login` is accepted.
    let creds_with_expiry = format!("{creds_encoded}expires_at_ms = 1798761599000\n");
    assert_eq!(
        ClientCredentials::decode_text(&creds_with_expiry).unwrap(),
        creds
    );
    let creds_bad_expiry = format!("{creds_encoded}expires_at_ms = not-a-number\n");
    assert_eq!(
        ClientCredentials::decode_text(&creds_bad_expiry).unwrap_err(),
        TransportError::MalformedFrame("expires_at_ms")
    );

    // Unknown keys are rejected for both transport profiles and client credentials.
    let profile_unknown = format!("{encoded}unexpected_key = injected\n");
    assert_eq!(
        ClientTransportProfile::decode_text(&profile_unknown).unwrap_err(),
        TransportError::MalformedFrame("unknown transport profile key")
    );
    let creds_unknown = format!("{creds_encoded}unexpected_key = injected\n");
    assert_eq!(
        ClientCredentials::decode_text(&creds_unknown).unwrap_err(),
        TransportError::MalformedFrame("unknown client credentials key")
    );
}

#[test]
fn fetch_https_bundle_downloads_over_tls13_and_rejects_plaintext_and_redirects() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
        PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    // Plaintext HTTP must be refused immediately.
    assert!(fetch_https_bundle(
        "http://127.0.0.1:80/bundle.txt",
        None,
        Duration::from_secs(1),
        65536
    )
    .is_err());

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
        .push(DnType::CommonName, "test-https-ca");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[1]));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();

    let srv_key = TestKey::new();
    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    srv_params.serial_number = Some(SerialNumber::from_slice(&[2]));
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
    let expected_body = b"schema = pqvcs/hosted-enrollment-bundle/v1\ntest = ok\n".to_vec();
    let body_clone = expected_body.clone();
    let server_handle = thread::spawn(move || {
        for (idx, resp_status) in [(0, "200 OK"), (1, "302 Found")] {
            let (stream, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            let mut req_buf = [0u8; 512];
            let _ = tls.read(&mut req_buf);
            let resp = if idx == 0 {
                format!(
                    "HTTP/1.1 {resp_status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_clone.len()
                )
            } else {
                format!("HTTP/1.1 {resp_status}\r\nLocation: https://evil.example/\r\nConnection: close\r\n\r\n")
            };
            let _ = tls.write_all(resp.as_bytes());
            if idx == 0 {
                let _ = tls.write_all(&body_clone);
            }
            let _ = tls.flush();
        }
    });

    let url = format!("https://127.0.0.1:{port}/bundle.txt");
    let fetched = fetch_https_bundle(&url, Some(&ca_der), Duration::from_secs(5), 65536)
        .expect("TLS 1.3 HTTPS bundle fetch must succeed");
    assert_eq!(fetched, expected_body);

    // Redirect response (302) must be refused.
    assert!(
        fetch_https_bundle(&url, Some(&ca_der), Duration::from_secs(5), 65536).is_err(),
        "HTTP 302 redirect must be refused"
    );

    let _ = server_handle.join();
}
