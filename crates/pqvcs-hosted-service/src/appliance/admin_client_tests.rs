use std::io::Cursor;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::admin_client::{
    read_framed_admin_response, remote_export_audit, send_admin_json, validate_admin_request,
    AdminExchangeError, RemoteAdminClientConfig,
};

fn test_config(endpoint: &str, token: Option<&str>) -> RemoteAdminClientConfig {
    RemoteAdminClientConfig {
        admin_endpoint: endpoint.to_owned(),
        ca_cert_file: None,
        operator_credentials_file: None,
        admin_token: token.map(ToOwned::to_owned),
        server_name: None,
    }
}

#[test]
fn validate_admin_request_accepts_clean_endpoints_ipv6_base_paths_and_trimmed_tokens() {
    let cfg = test_config(
        "  https://appliance.example.com:8448/base/path/ \n",
        Some("  clean-token-123\r\n"),
    );
    let validated =
        validate_admin_request(&cfg, "GET", "/v1/admin/audit?format=jsonl").expect("valid");
    assert_eq!(validated.host, "appliance.example.com");
    assert_eq!(validated.port, 8448);
    assert_eq!(validated.authority, "appliance.example.com:8448");
    assert_eq!(
        validated.full_path,
        "/base/path/v1/admin/audit?format=jsonl"
    );
    assert_eq!(validated.bearer_token, Some("clean-token-123"));

    let ipv6_cfg = test_config("https://[::1]:8448/prefix", Some("tok"));
    let validated_ipv6 =
        validate_admin_request(&ipv6_cfg, "POST", "/v1/admin/repos").expect("valid ipv6");
    assert_eq!(validated_ipv6.host, "::1");
    assert_eq!(validated_ipv6.port, 8448);
    assert_eq!(validated_ipv6.authority, "[::1]:8448");
    assert_eq!(validated_ipv6.full_path, "/prefix/v1/admin/repos");

    let default_port_ipv6 = test_config("https://[::1]", None);
    let validated_default = validate_admin_request(&default_port_ipv6, "GET", "/v1/admin/audit")
        .expect("valid default ipv6");
    assert_eq!(validated_default.host, "::1");
    assert_eq!(validated_default.port, 443);
    assert_eq!(validated_default.full_path, "/v1/admin/audit");
    assert_eq!(validated_default.bearer_token, None);

    let blank_token_cfg = test_config("https://127.0.0.1:8448", Some("   \n"));
    let validated_blank =
        validate_admin_request(&blank_token_cfg, "GET", "/v1/admin/audit").expect("valid");
    assert_eq!(validated_blank.bearer_token, None);
}

#[test]
fn validate_admin_request_rejects_malformed_authority_path_route_method_and_token() {
    let bad_endpoints = [
        "http://127.0.0.1:8448",
        "https://",
        "https:///",
        "https://user:pass@127.0.0.1:8448",
        "https://127.0.0.1:8448\r\nX-Injected: 1",
        "https://127.0.0.1:8448/base\r\nX-Injected-Path: marker-2",
        "https://127.0.0.1:8448/base\nX-Injected: 1",
        "https://127.0.0.1:8448/base\0evil",
        "https://127.0.0.1:8448/base\x7fevil",
        "https://127.0.0.1:8448/base path",
        "https://127.0.0.1:8448/base?query=1",
        "https://127.0.0.1:8448/base#frag",
        "https://127.0.0.1:8448?query=1",
        "https://127.0.0.1:8448#frag",
        "https://127.0.0.1 8448",
        "https://[]:8448",
    ];
    for endpoint in bad_endpoints {
        let cfg = test_config(endpoint, Some("clean-token"));
        assert!(
            validate_admin_request(&cfg, "GET", "/v1/admin/audit").is_err(),
            "expected endpoint to be rejected: {endpoint:?}"
        );
    }

    let bad_tokens = [
        "tok-canary\r\nX-Injected-Token: marker-1",
        "tok-canary\nX-Injected-Token: marker-1",
        "tok-canary\rX-Injected-Token: marker-1",
        "tok-canary\0evil",
        "tok-canary\x7fevil",
        "tok-canary embedded-space",
        "tok-canary\tembedded-tab",
        "\0",
    ];
    for token in bad_tokens {
        let cfg = test_config("https://127.0.0.1:8448", Some(token));
        let err = validate_admin_request(&cfg, "GET", "/v1/admin/audit")
            .expect_err("expected token to be rejected");
        assert!(
            !err.contains("tok-canary") && !err.contains("marker-1"),
            "error message must not echo raw token value: {err}"
        );
    }

    let clean_cfg = test_config("https://127.0.0.1:8448", Some("clean-token"));
    for bad_route in [
        "",
        "v1/admin/audit",
        "/v1/admin/audit\r\nX-Injected: 1",
        "/v1/admin/audit?format=jsonl\r\nX-Injected: 1",
        "/v1/admin/audit\0",
        "/v1/admin/audit space",
        "/v1/admin/audit#frag",
    ] {
        assert!(
            validate_admin_request(&clean_cfg, "GET", bad_route).is_err(),
            "expected route to be rejected: {bad_route:?}"
        );
    }

    for bad_method in ["", "GET\r\n", "GET ", "GET\0", "GET\x7f"] {
        assert!(
            validate_admin_request(&clean_cfg, bad_method, "/v1/admin/audit").is_err(),
            "expected method to be rejected: {bad_method:?}"
        );
    }
}

#[test]
fn send_admin_json_rejects_crlf_and_control_chars_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    listener.set_nonblocking(true).expect("nonblocking");
    let saw_connection = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let saw_clone = Arc::clone(&saw_connection);
    let stop_clone = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(_) => {
                    saw_clone.store(true, Ordering::SeqCst);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let bad_token_cfg = test_config(
        &format!("https://{addr}"),
        Some("secret-canary\r\nX-Injected-Token: marker-1"),
    );
    let token_err = send_admin_json(&bad_token_cfg, "GET", "/v1/admin/audit", None)
        .expect_err("CRLF token must fail before connecting");
    assert!(!token_err.contains("secret-canary"));

    let bad_endpoint_cfg = test_config(
        &format!("https://{addr}/base\r\nX-Injected-Path: marker-2"),
        Some("clean-token"),
    );
    let endpoint_err = remote_export_audit(&bad_endpoint_cfg, None)
        .expect_err("CRLF endpoint must fail before connecting");
    assert!(endpoint_err.contains("--admin-endpoint"));

    let nul_token_cfg = test_config(&format!("https://{addr}"), Some("tok\0nul"));
    assert!(remote_export_audit(&nul_token_cfg, None).is_err());

    let ws_endpoint_cfg = test_config(&format!("https://{addr}/bad path"), Some("clean-token"));
    assert!(remote_export_audit(&ws_endpoint_cfg, None).is_err());

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join listener");
    assert!(
        !saw_connection.load(Ordering::SeqCst),
        "rejected admin requests must not open a TCP connection"
    );
}

#[test]
fn read_framed_admin_response_handles_content_length_chunked_and_connection_close() {
    let ka_wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\n{\"status\":\"ok\"}";
    let mut cursor = Cursor::new(&ka_wire[..]);
    let (status, body, reusable) = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect("keep-alive Content-Length response");
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"status":"ok"}"#);
    assert!(reusable);

    let close_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    let mut cursor = Cursor::new(&close_wire[..]);
    let (status, body, reusable) = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect("close response");
    assert_eq!(status, 200);
    assert_eq!(body, b"{}");
    assert!(!reusable);

    let chunked_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n7\r\n{\"ok\": \r\n5\r\ntrue}\r\n0\r\nX-Trailer: done\r\n\r\n";
    let mut cursor = Cursor::new(&chunked_wire[..]);
    let (status, body, reusable) = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect("chunked keep-alive response");
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"ok": true}"#);
    assert!(reusable);

    let mut empty_cursor = Cursor::new(&b""[..]);
    let err = read_framed_admin_response(
        &mut empty_cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    );
    assert!(matches!(err, Err(AdminExchangeError::StalePooled(_))));
}

#[test]
fn read_framed_admin_response_treats_connection_aborted_as_stale_pooled() {
    struct FailingReader(std::io::ErrorKind);
    impl std::io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(self.0, "simulated peer close"))
        }
    }

    for kind in [
        std::io::ErrorKind::ConnectionAborted,
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::BrokenPipe,
        std::io::ErrorKind::UnexpectedEof,
    ] {
        let mut reader = FailingReader(kind);
        let err = read_framed_admin_response(
            &mut reader,
            "GET",
            Instant::now(),
            Duration::from_secs(5),
            1024,
        );
        assert!(
            matches!(err, Err(AdminExchangeError::StalePooled(_))),
            "expected {kind:?} before response bytes to classify as StalePooled, got {err:?}"
        );
    }

    let mut fatal_reader = FailingReader(std::io::ErrorKind::PermissionDenied);
    let err = read_framed_admin_response(
        &mut fatal_reader,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    );
    assert!(
        matches!(err, Err(AdminExchangeError::Fatal(_))),
        "expected PermissionDenied to classify as Fatal, got {err:?}"
    );
}

#[test]
fn read_framed_admin_response_chunked_edge_cases_and_keep_alive_boundaries() {
    let pipelined_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2;ext=1\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\nHTTP/1.1 200 OK\r\n";
    let mut cursor = Cursor::new(&pipelined_wire[..]);
    let (status, body, reusable) = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect("chunked response with trailing pipelined bytes");
    assert_eq!(status, 200);
    assert_eq!(body, b"{}");
    assert!(
        !reusable,
        "connection with trailing pipelined bytes must not be marked reusable"
    );

    let truncated_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
    let mut cursor = Cursor::new(&truncated_wire[..]);
    let err = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect_err("truncated chunked response must fail");
    assert!(
        matches!(err, AdminExchangeError::Fatal(ref msg) if msg.contains("truncated chunked")),
        "unexpected error for truncated chunked response: {err:?}"
    );

    let malformed_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n";
    let mut cursor = Cursor::new(&malformed_wire[..]);
    let err = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        1024,
    )
    .expect_err("malformed chunked response must fail");
    assert!(
        matches!(err, AdminExchangeError::Fatal(ref msg) if msg.contains("malformed chunked")),
        "unexpected error for malformed chunked response: {err:?}"
    );

    let oversized_wire =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n";
    let mut cursor = Cursor::new(&oversized_wire[..]);
    let err = read_framed_admin_response(
        &mut cursor,
        "GET",
        Instant::now(),
        Duration::from_secs(5),
        8,
    )
    .expect_err("oversized chunked response must fail");
    assert!(
        matches!(err, AdminExchangeError::Fatal(ref msg) if msg.contains("exceeded maximum allowed size")),
        "unexpected error for oversized chunked response: {err:?}"
    );
}

#[test]
fn read_framed_admin_response_decodes_16_mib_chunked_body_in_linear_time() {
    use super::admin_pool::{ADMIN_CLIENT_TIMEOUT, MAX_ADMIN_RESPONSE_BYTES};

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_read: usize,
    }
    impl std::io::Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let remaining = self.data.len().saturating_sub(self.pos);
            if remaining == 0 {
                return Ok(0);
            }
            let n = remaining.min(buf.len()).min(self.max_read);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    const CHUNK_SIZE: usize = 16 * 1024;
    let mut wire = Vec::with_capacity(MAX_ADMIN_RESPONSE_BYTES + 12 * 1024);
    wire.extend_from_slice(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
    );
    let mut block = vec![0u8; CHUNK_SIZE];
    let mut produced = 0usize;
    let mut tag = 0u8;
    while produced < MAX_ADMIN_RESPONSE_BYTES {
        let len = CHUNK_SIZE.min(MAX_ADMIN_RESPONSE_BYTES - produced);
        block[..len].fill(tag);
        wire.extend_from_slice(format!("{len:x}\r\n").as_bytes());
        wire.extend_from_slice(&block[..len]);
        wire.extend_from_slice(b"\r\n");
        produced += len;
        tag = tag.wrapping_add(1);
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    let mut reader = ChunkedReader {
        data: &wire,
        pos: 0,
        max_read: 4096,
    };
    let start = Instant::now();
    let (status, body, reusable) = read_framed_admin_response(
        &mut reader,
        "GET",
        start,
        ADMIN_CLIENT_TIMEOUT,
        MAX_ADMIN_RESPONSE_BYTES,
    )
    .expect("16 MiB chunked admin response should succeed");
    let elapsed = start.elapsed();

    assert_eq!(status, 200);
    assert_eq!(body.len(), MAX_ADMIN_RESPONSE_BYTES);
    assert_eq!(body[0], 0);
    assert_eq!(body[CHUNK_SIZE], 1);
    assert_eq!(body[MAX_ADMIN_RESPONSE_BYTES - 1], tag.wrapping_sub(1));
    assert!(reusable);
    assert!(
        elapsed < Duration::from_secs(5),
        "16 MiB chunked admin response took {elapsed:?}, expected linear O(N) runtime"
    );
}
