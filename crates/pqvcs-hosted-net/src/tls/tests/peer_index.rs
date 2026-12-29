use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

use super::{client_credential, echo_handler, scope, CLIENT, SERVICE};
use crate::tls::verifier::{PeerConfigSource, SharedTlsPeers, TlsPeerSnapshot};
use crate::tls::{PeerPin, TlsPeerReloadHandle};
use crate::{
    descriptor, encode_error, encode_hello, read_frame, serve_framed_session, write_frame,
    CancellationToken, ChallengeTable, Deadline, HostedRequest, HostedScope, KeepAliveConfig,
    NonceTable, PeerCredential, PeerRole, ServiceConfig, TransportError,
};

fn make_snapshot_with_many_peers(
    peer_count: usize,
) -> (BTreeMap<String, PeerPin>, TlsPeerSnapshot) {
    let mut pins = BTreeMap::new();
    let mut peers = Vec::with_capacity(peer_count);
    for i in 0..peer_count {
        let identity = format!("peer-{i:04}.test");
        let role = if i % 5 == 0 {
            PeerRole::Operator
        } else {
            PeerRole::Client
        };
        let mut digest = [0u8; 48];
        digest[..8].copy_from_slice(&(i as u64).to_be_bytes());
        pins.insert(
            identity.clone(),
            PeerPin {
                role,
                leaf_digests: BTreeSet::from([digest]),
            },
        );
        let mut secret = vec![0x42u8; 32];
        secret[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let cred = match role {
            PeerRole::Client => PeerCredential::client(identity, secret),
            PeerRole::Operator => PeerCredential::operator(identity, secret),
        };
        peers.push(cred);
    }
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers,
    };
    let snap = TlsPeerSnapshot::new(&pins, &BTreeSet::new(), framed).expect("valid snapshot");
    (pins, snap)
}

#[test]
fn peer_index_resolves_known_and_rejects_unknown_identities() {
    let (_pins, snap) = make_snapshot_with_many_peers(256);

    for i in [0usize, 1, 5, 127, 255] {
        let id = format!("peer-{i:04}.test");
        let cred = snap.peer(&id).expect("indexed peer must be found");
        assert_eq!(cred.identity, id);
        let expected_role = if i % 5 == 0 {
            PeerRole::Operator
        } else {
            PeerRole::Client
        };
        assert_eq!(cred.role, expected_role);
        assert_eq!(&cred.secret[..8], &(i as u64).to_be_bytes());
    }
    assert!(snap.peer("unknown-peer.test").is_none());
    assert!(snap.peer("").is_none());

    let shared = SharedTlsPeers::new(snap);
    let mut leaf_digest = [0u8; 48];
    leaf_digest[..8].copy_from_slice(&42u64.to_be_bytes());
    let source = PeerConfigSource::Shared(&shared, leaf_digest);
    let active = source.resolve().expect("enrolled digest resolves");
    assert_eq!(
        active.peer("peer-0042.test").map(|p| p.identity.as_str()),
        Some("peer-0042.test")
    );
    assert!(active.peer("nonexistent.test").is_none());
}

#[test]
fn peer_index_updates_atomically_on_reload() {
    let (mut pins, snap) = make_snapshot_with_many_peers(8);
    let shared = SharedTlsPeers::new(snap);

    // Replace peers with a new peer added and peer-0000 removed.
    pins.remove("peer-0000.test");
    let mut new_digest = [0u8; 48];
    new_digest[..8].copy_from_slice(&999u64.to_be_bytes());
    pins.insert(
        "peer-0999.test".to_owned(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([new_digest]),
        },
    );
    let mut next_peers: Vec<PeerCredential> = (1..8)
        .map(|i| {
            let id = format!("peer-{i:04}.test");
            let mut secret = vec![0x42u8; 32];
            secret[..8].copy_from_slice(&(i as u64).to_be_bytes());
            if i % 5 == 0 {
                PeerCredential::operator(id, secret)
            } else {
                PeerCredential::client(id, secret)
            }
        })
        .collect();
    next_peers.push(PeerCredential::client("peer-0999.test", vec![0x99u8; 32]));

    let handle = TlsPeerReloadHandle::new(shared.clone());
    handle
        .reload(&pins, &BTreeSet::new(), next_peers)
        .expect("reload succeeds");

    let reloaded = shared.load().expect("load reloaded snapshot");
    assert!(reloaded.peer("peer-0000.test").is_none());
    assert_eq!(
        reloaded.peer("peer-0999.test").map(|p| p.secret.as_slice()),
        Some([0x99u8; 32].as_slice())
    );
    assert!(reloaded.peer("peer-0005.test").is_some());
}

#[test]
fn serve_framed_session_with_indexed_snapshot_rejects_unknown_mismatched_and_out_of_scope_peers() {
    let allowed_scope = scope();
    let other_scope = HostedScope::new([9; 16], [8; 16], [7; 16], [6; 16], "other").unwrap();
    let mut pins = BTreeMap::new();
    let leaf_digest = [0xAA; 48];
    pins.insert(
        CLIENT.to_owned(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([leaf_digest]),
        },
    );
    let scoped_peer = client_credential().allow_scope(allowed_scope.clone());
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![scoped_peer],
    };
    let snap = TlsPeerSnapshot::new(&pins, &BTreeSet::new(), framed).expect("valid snapshot");
    let shared = SharedTlsPeers::new(snap);

    let cases = [
        (
            "unknown-peer.test",
            allowed_scope.clone(),
            Some((CLIENT, PeerRole::Client)),
            TransportError::AuthenticationFailed,
        ),
        (
            CLIENT,
            allowed_scope.clone(),
            Some((CLIENT, PeerRole::Operator)),
            TransportError::AuthenticationFailed,
        ),
        (
            CLIENT,
            other_scope,
            Some((CLIENT, PeerRole::Client)),
            TransportError::ScopeDenied,
        ),
    ];

    for (hello_identity, hello_scope, expected_peer, expected_err) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let shared_srv = shared.clone();
        let expected_owned = expected_peer.map(|(id, role)| (id.to_owned(), role));
        let srv = std::thread::spawn(move || {
            let (mut server_stream, _) = listener.accept().expect("accept");
            let challenges = Mutex::new(ChallengeTable::new());
            let nonces = Mutex::new(NonceTable::new());
            let handler = echo_handler();
            let exp_ref = expected_owned
                .as_ref()
                .map(|(id, role)| (id.as_str(), *role));
            serve_framed_session(
                &mut server_stream,
                PeerConfigSource::Shared(&shared_srv, leaf_digest),
                &handler,
                &challenges,
                &nonces,
                exp_ref,
                KeepAliveConfig::single_request(),
                &CancellationToken::new(),
            )
        });

        let mut client_stream = TcpStream::connect(addr).expect("connect");
        let req = HostedRequest {
            scope: hello_scope.clone(),
            operation: "status".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: b"hello".to_vec(),
        };
        let hello = encode_hello(hello_identity, &req, descriptor(&req).expect("descriptor"))
            .expect("hello");
        write_frame(
            &mut client_stream,
            &hello,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .expect("write hello");
        let err_frame = read_frame(
            &mut client_stream,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .expect("read error frame");
        assert_eq!(err_frame, encode_error(expected_err.clone()));
        let srv_err = srv.join().expect("server thread").unwrap_err();
        assert_eq!(srv_err, expected_err);
    }
}
