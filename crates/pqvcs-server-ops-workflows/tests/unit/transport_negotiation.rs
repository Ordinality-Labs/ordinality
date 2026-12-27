use pqvcs_server_ops_workflows::transport_negotiation::{
    check_resume, negotiate, Handshake, Protocol, TransportPolicy, TransportRefusal, ALPN_H2,
    ALPN_HTTP11, GROUP_X25519_MLKEM768, PROVIDER, TLS_1_3,
};

// Feature: m4-server-core, Property AT-04/AT-C08: transport negotiation positive and downgrade mutants

fn policy() -> TransportPolicy {
    TransportPolicy {
        profile: 7,
        policy_version: 3,
        cert: [9; 48],
        floor: 5,
    }
}
type Mutant = (fn(&mut Handshake), TransportRefusal);

fn hs() -> Handshake {
    Handshake {
        tls_version: TLS_1_3,
        group: GROUP_X25519_MLKEM768,
        early_data: false,
        profile: 7,
        cert: [9; 48],
        floor: 5,
        alpn: vec![ALPN_HTTP11.to_vec(), ALPN_H2.to_vec()],
    }
}

#[test]
fn valid_peer_succeeds_and_prefers_h2() {
    let n = negotiate(&policy(), &hs()).unwrap();
    assert_eq!(n.protocol, Protocol::Http2);
    assert_eq!(n.floor, 5);
    assert_eq!(n.binding.provider, PROVIDER);
    let mut h = hs();
    h.alpn = vec![ALPN_HTTP11.to_vec()];
    h.floor = 8;
    let n = negotiate(&policy(), &h).unwrap();
    assert_eq!((n.protocol, n.floor), (Protocol::Http11, 8));
}

#[test]
fn each_downgrade_is_refused_with_426_and_its_own_code() {
    let cases: [Mutant; 7] = [
        (|h| h.early_data = true, TransportRefusal::EarlyData),
        (|h| h.tls_version = 0x0303, TransportRefusal::TlsVersion),
        (|h| h.group = 0x001D, TransportRefusal::UnsupportedGroup),
        (|h| h.profile = 8, TransportRefusal::Profile),
        (|h| h.cert = [1; 48], TransportRefusal::CertificatePin),
        (|h| h.floor = 4, TransportRefusal::FloorDowngrade),
        (
            |h| h.alpn = vec![b"spdy/3".to_vec()],
            TransportRefusal::Alpn,
        ),
    ];
    for (mutate, want) in cases {
        let mut h = hs();
        mutate(&mut h);
        let got = negotiate(&policy(), &h).unwrap_err();
        assert_eq!(got, want);
        assert_eq!(got.http_status(), 426);
    }
}

#[test]
fn early_data_is_refused_before_any_other_check() {
    let mut h = hs();
    h.early_data = true;
    h.tls_version = 0x0303;
    h.group = 1;
    assert_eq!(negotiate(&policy(), &h), Err(TransportRefusal::EarlyData));
}

#[test]
fn resumption_needs_the_same_binding() {
    let n = negotiate(&policy(), &hs()).unwrap();
    assert_eq!(check_resume(&n.binding, &n), Ok(()));
    let mut old = n.binding.clone();
    old.policy_version = 2;
    assert_eq!(check_resume(&old, &n), Err(TransportRefusal::TicketBinding));
    let mut old = n.binding.clone();
    old.group = 0x001D;
    assert_eq!(check_resume(&old, &n), Err(TransportRefusal::TicketBinding));
}
