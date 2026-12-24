#[cfg(test)]
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::hmac::{sign as legacy_hmac_sign, Key as LegacyKey, HMAC_SHA384};

use crate::framing::{
    decode_hello, descriptor_from_bytes, encode_auth_frame_bytes, encode_hello_v1_bytes,
    encode_hello_v2, sign_auth_request, sign_auth_response, HELLO_V2_TAG,
};
use crate::{
    client_framed_exchange_retryable, decode_auth_response_or_error, decode_challenge,
    decode_challenge_or_error, read_frame, write_frame, AuthenticatedClient, CancellationToken,
    Deadline, HelloVersion, HostedRequest, HostedResponse, HostedScope, HostedTransport,
    PeerCredential, ServiceConfig, ServiceListener, TransportError, IO_POLL_INTERVAL, REQUEST_TAG,
    SIGNATURE_TAG,
};

fn test_scope() -> HostedScope {
    HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap()
}

fn other_scope() -> HostedScope {
    HostedScope::new([9; 16], [8; 16], [7; 16], [6; 16], "other").unwrap()
}

fn test_credential() -> PeerCredential {
    PeerCredential::client("client", b"test-peer-secret-32-bytes-long!!!!".to_vec())
}

fn test_request(payload: Vec<u8>) -> HostedRequest {
    HostedRequest {
        scope: test_scope(),
        operation: "status".into(),
        request_id: b"v2-req-1".to_vec(),
        expected_revision: 0,
        payload,
    }
}

/// Recording stream wrapper that captures every byte written by the client.
struct RecordingStream {
    inner: TcpStream,
    written: Vec<u8>,
}

impl RecordingStream {
    fn connect(addr: SocketAddr) -> Self {
        let inner = TcpStream::connect(addr).unwrap();
        let _ = inner.set_nodelay(true);
        inner.set_read_timeout(Some(IO_POLL_INTERVAL)).unwrap();
        inner.set_write_timeout(Some(IO_POLL_INTERVAL)).unwrap();
        Self {
            inner,
            written: Vec::new(),
        }
    }

    fn parse_written_frames(&self) -> Vec<&[u8]> {
        let mut frames = Vec::new();
        let mut pos = 0usize;
        while pos < self.written.len() {
            let len = u32::from_be_bytes(self.written[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            frames.push(&self.written[pos..pos + len]);
            pos += len;
        }
        assert_eq!(pos, self.written.len());
        frames
    }
}

impl Read for RecordingStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for RecordingStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn raw_v2_start(
    addr: SocketAddr,
    scope: &HostedScope,
    request_descriptor: [u8; 48],
) -> (TcpStream, [u8; 16], [u8; 16]) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let deadline = Deadline::after(Duration::from_secs(2));
    let cancel = CancellationToken::new();
    let hello = encode_hello_v2("client", scope, request_descriptor).unwrap();
    write_frame(&mut stream, &hello, deadline, &cancel).unwrap();
    let challenge = decode_challenge(&read_frame(&mut stream, deadline, &cancel).unwrap()).unwrap();
    (stream, challenge.1, challenge.2)
}

fn raw_send_auth(
    stream: &mut TcpStream,
    request_bytes: &[u8],
    request_descriptor: [u8; 48],
    token: [u8; 16],
    session: [u8; 16],
    nonce: [u8; 16],
) -> Result<HostedResponse, TransportError> {
    let deadline = Deadline::after(Duration::from_secs(2));
    let cancel = CancellationToken::new();
    let sig = sign_auth_request(
        b"test-peer-secret-32-bytes-long!!!!",
        request_bytes,
        token,
        nonce,
        session,
    );
    let frame = encode_auth_frame_bytes(request_bytes, token, nonce, &sig)?;
    write_frame(stream, &frame, deadline, &cancel)?;
    decode_auth_response_or_error(
        &read_frame(stream, deadline, &cancel)?,
        b"test-peer-secret-32-bytes-long!!!!",
        token,
        session,
        request_descriptor,
    )
}

#[test]
fn streaming_hmac_matches_legacy_concatenated_hmac() {
    let secret = b"test-peer-secret-32-bytes-long!!!!";
    let req_bytes = test_request(vec![0xAB; 4096]).encode().unwrap();
    let token = [0x11; 16];
    let nonce = [0x22; 16];
    let session = [0x33; 16];
    let desc = descriptor_from_bytes(&req_bytes);

    let key = LegacyKey::new(HMAC_SHA384, secret);
    let legacy_req = legacy_hmac_sign(
        &key,
        &[SIGNATURE_TAG, &req_bytes, &token, &nonce, &session].concat(),
    );
    let streamed_req = sign_auth_request(secret, &req_bytes, token, nonce, session);
    assert_eq!(streamed_req.as_slice(), legacy_req.as_ref());

    let resp_bytes = HostedResponse::accepted(b"r1".to_vec(), vec![0xCD; 1024])
        .unwrap()
        .encode()
        .unwrap();
    let legacy_resp = legacy_hmac_sign(
        &key,
        &[SIGNATURE_TAG, &resp_bytes, &token, &session, &desc].concat(),
    );
    let streamed_resp = sign_auth_response(secret, &resp_bytes, token, session, desc).unwrap();
    assert_eq!(streamed_resp.as_slice(), legacy_resp.as_ref());
}

#[test]
fn hello_v2_and_v1_decode_dispatch_and_reject_malformed() {
    let req = test_request(vec![0x77; 64 * 1024]);
    let req_bytes = req.encode().unwrap();
    let desc = descriptor_from_bytes(&req_bytes);

    let v2_frame = encode_hello_v2("client", &req.scope, desc).unwrap();
    assert!(v2_frame.starts_with(HELLO_V2_TAG));
    assert!(
        v2_frame.len() <= 600,
        "HELLO_V2 frame must stay compact: {} bytes",
        v2_frame.len()
    );
    let (id2, scope2, desc2) = decode_hello(&v2_frame).unwrap();
    assert_eq!(id2, "client");
    assert_eq!(scope2, req.scope);
    assert_eq!(desc2, desc);

    // Trailing bytes on HELLO_V2 must be rejected.
    let mut trailing = v2_frame.clone();
    trailing.push(0);
    assert_eq!(
        decode_hello(&trailing),
        Err(TransportError::MalformedFrame("trailing"))
    );

    // Legacy v1 frame decodes to identical identity, scope, and descriptor.
    let v1_frame = encode_hello_v1_bytes("client", &req_bytes, desc).unwrap();
    let (id1, scope1, desc1) = decode_hello(&v1_frame).unwrap();
    assert_eq!(id1, "client");
    assert_eq!(scope1, req.scope);
    assert_eq!(desc1, desc);

    // Unknown hello tag is rejected.
    assert_eq!(
        decode_hello(b"pqvcs/hostedhello/v99\0"),
        Err(TransportError::UnknownFrame)
    );
}

#[test]
fn single_exchange_writes_large_payload_only_once_and_bounds_hello_v2_size() {
    let payload_len = 512 * 1024;
    let req = test_request(vec![0x42; payload_len]);
    let req_bytes = req.encode().unwrap();
    let req_desc = descriptor_from_bytes(&req_bytes);

    let peer = test_credential();
    let service = ServiceListener::bind(
        ServiceConfig::loopback(peer.clone()),
        move |_, r: HostedRequest| {
            assert_eq!(r.payload.len(), payload_len);
            HostedResponse::accepted(r.request_id, b"ok".to_vec())
        },
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let server = std::thread::spawn(move || service.serve_once());

    let mut recording = RecordingStream::connect(addr);
    let resp = client_framed_exchange_retryable(
        &mut recording,
        &peer,
        "service",
        &req,
        &req_bytes,
        req_desc,
        HelloVersion::V2,
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    )
    .ok()
    .expect("v2 framed exchange must succeed");
    assert_eq!(resp.outcome, "host-accepted");
    server.join().unwrap().unwrap();

    let frames = recording.parse_written_frames();
    assert_eq!(
        frames.len(),
        2,
        "exchange must write exactly HELLO_V2 and REQUEST frames"
    );
    assert!(frames[0].starts_with(HELLO_V2_TAG));
    assert!(
        frames[0].len() <= 600,
        "HELLO_V2_TAG frame exceeded header size bound: {} bytes",
        frames[0].len()
    );
    assert!(frames[1].starts_with(REQUEST_TAG));

    // Total upstream wire bytes must carry at most ONE copy of the 512 KiB payload.
    assert!(
        recording.written.len() < payload_len + 2048,
        "expected single copy of {payload_len}-byte payload, got {} total upstream bytes",
        recording.written.len()
    );
}

#[test]
fn legacy_v1_clients_interoperate_with_v2_capable_server() {
    let peer = test_credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| {
                HostedResponse::accepted(r.request_id, r.payload.len().to_be_bytes().to_vec())
            },
        )
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

    let v1_client =
        AuthenticatedClient::new(addr, peer.clone()).with_hello_version(HelloVersion::V1);
    let v2_client = AuthenticatedClient::new(addr, peer).with_hello_version(HelloVersion::V2);

    for (idx, payload_size) in [128usize, 64 * 1024, 512 * 1024].into_iter().enumerate() {
        let req_v1 = HostedRequest {
            scope: test_scope(),
            operation: "status".into(),
            request_id: format!("v1-{idx}").into_bytes(),
            expected_revision: 0,
            payload: vec![0x11; payload_size],
        };
        let resp_v1 = v1_client
            .exchange(
                req_v1,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("v1 client must succeed against v2-capable server");
        assert_eq!(resp_v1.result, payload_size.to_be_bytes());

        let req_v2 = HostedRequest {
            scope: test_scope(),
            operation: "status".into(),
            request_id: format!("v2-{idx}").into_bytes(),
            expected_revision: 0,
            payload: vec![0x22; payload_size],
        };
        let resp_v2 = v2_client
            .exchange(
                req_v2,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("v2 client must succeed against v2-capable server");
        assert_eq!(resp_v2.result, payload_size.to_be_bytes());
    }

    drop((v1_client, v2_client));
    cancel.cancel();
    server.join().unwrap().unwrap();
}

#[test]
fn v2_enforces_scope_descriptor_tampering_stale_challenge_and_nonce_replay() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_handler = Arc::clone(&calls);
    let peer = test_credential().allow_scope(test_scope());
    let mut cfg = ServiceConfig::loopback(peer.clone());
    cfg.challenge_lifetime = Duration::from_secs(10);
    let service = Arc::new(
        ServiceListener::bind(cfg, move |_, r: HostedRequest| {
            calls_handler.fetch_add(1, Ordering::SeqCst);
            HostedResponse::accepted(r.request_id, b"ok".to_vec())
        })
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

    // 1. Scope rejection on HELLO_V2 before challenge is issued.
    {
        let mut denied_req = test_request(b"denied".to_vec());
        denied_req.scope = other_scope();
        let desc = descriptor_from_bytes(&denied_req.encode().unwrap());
        let mut stream = TcpStream::connect(addr).unwrap();
        let dl = Deadline::after(Duration::from_secs(2));
        let c = CancellationToken::new();
        write_frame(
            &mut stream,
            &encode_hello_v2("client", &other_scope(), desc).unwrap(),
            dl,
            &c,
        )
        .unwrap();
        let reply = read_frame(&mut stream, dl, &c).unwrap();
        assert_eq!(
            decode_challenge_or_error(&reply),
            Err(TransportError::ScopeDenied)
        );
    }

    // 2. Descriptor mismatch / tampered payload after HELLO_V2.
    {
        let orig = test_request(b"original".to_vec());
        let orig_desc = descriptor_from_bytes(&orig.encode().unwrap());
        let mut tampered = orig.clone();
        tampered.payload = b"tampered".to_vec();
        let tampered_bytes = tampered.encode().unwrap();
        let (mut stream, token, session) = raw_v2_start(addr, &orig.scope, orig_desc);
        let err = raw_send_auth(
            &mut stream,
            &tampered_bytes,
            orig_desc,
            token,
            session,
            [1; 16],
        );
        assert_eq!(err, Err(TransportError::AuthenticationFailed));
    }

    // 3. Scope spoofing: allowed scope in HELLO_V2, denied scope in REQUEST_TAG matching descriptor.
    {
        let mut denied_req = test_request(b"spoofed".to_vec());
        denied_req.scope = other_scope();
        let denied_bytes = denied_req.encode().unwrap();
        let denied_desc = descriptor_from_bytes(&denied_bytes);
        let (mut stream, token, session) = raw_v2_start(addr, &test_scope(), denied_desc);
        let err = raw_send_auth(
            &mut stream,
            &denied_bytes,
            denied_desc,
            token,
            session,
            [2; 16],
        );
        assert_eq!(err, Err(TransportError::ScopeDenied));
    }

    // 4. Stale challenge token.
    {
        let req = test_request(b"stale".to_vec());
        let req_bytes = req.encode().unwrap();
        let desc = descriptor_from_bytes(&req_bytes);
        let (mut stream, _token, session) = raw_v2_start(addr, &req.scope, desc);
        let err = raw_send_auth(&mut stream, &req_bytes, desc, [0xEE; 16], session, [3; 16]);
        assert_eq!(err, Err(TransportError::StaleChallenge));
    }

    // 5. Valid v2 request succeeds once, then replayed nonce on a fresh challenge is rejected.
    {
        let req = test_request(b"valid".to_vec());
        let req_bytes = req.encode().unwrap();
        let desc = descriptor_from_bytes(&req_bytes);
        let reused_nonce = [0x44; 16];
        let (mut s1, tok1, ses1) = raw_v2_start(addr, &req.scope, desc);
        let ok = raw_send_auth(&mut s1, &req_bytes, desc, tok1, ses1, reused_nonce);
        assert!(ok.is_ok());

        let (mut s2, tok2, ses2) = raw_v2_start(addr, &req.scope, desc);
        let replay = raw_send_auth(&mut s2, &req_bytes, desc, tok2, ses2, reused_nonce);
        assert_eq!(replay, Err(TransportError::StaleChallenge));
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    cancel.cancel();
    server.join().unwrap().unwrap();
}
