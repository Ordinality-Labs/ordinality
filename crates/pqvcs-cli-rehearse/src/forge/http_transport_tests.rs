//! Unit and mock-server integration tests for HTTP transport hardening:
//! - Proxy configuration (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, Git `http.proxy`) & `CONNECT`
//! - TLS CA bundle env var precedence and native OS trust store loading
//! - Bounded retries with `Retry-After` on `429`/`403`/`502`/`503`/`504` for `GET`/`HEAD` only
//! - `307`/`308` method & body preservation

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use super::http::{resolve_and_validate_redirect, ForgeHttpClient};
use super::http_proxy::{
    establish_connect_tunnel, matches_no_proxy, parse_proxy_url, resolve_proxy_for,
};
use super::http_retry::parse_retry_after;
#[cfg(feature = "forge-https")]
use super::http_tls::{cached_tls_config, resolve_ca_source, CaSource};
use super::native_http_tests::{clear_all_forge_tokens, MockServer};
use super::{adapter_for, CheckStatus, ForgeKind, ForgeTarget};

fn clear_proxy_envs(env: &mut crate::env::EnvGuard) {
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        env.remove(var);
    }
    env.set("ORD_DISABLE_GIT_PROXY", "1");
}

#[test]
fn no_proxy_matches_wildcards_domains_ports_ipv6_and_cidrs() {
    assert!(matches_no_proxy("*", "api.github.com", 443));
    assert!(matches_no_proxy("example.com", "example.com", 443));
    assert!(matches_no_proxy("example.com", "api.example.com", 443));
    assert!(!matches_no_proxy("example.com", "badexample.com", 443));
    assert!(matches_no_proxy(".corp.internal", "git.corp.internal", 443));
    assert!(matches_no_proxy(".corp.internal", "corp.internal", 443));
    assert!(matches_no_proxy(
        "api.example.com:8443",
        "api.example.com",
        8443
    ));
    assert!(!matches_no_proxy(
        "api.example.com:8443",
        "api.example.com",
        443
    ));
    assert!(matches_no_proxy("127.0.0.0/8,::1/128", "127.0.0.42", 8080));
    assert!(matches_no_proxy("127.0.0.0/8,::1/128", "::1", 443));
    assert!(!matches_no_proxy("10.0.0.0/8", "192.168.1.1", 443));
    assert!(matches_no_proxy("[::1]:8080", "::1", 8080));
    assert!(!matches_no_proxy("[::1]:8080", "::1", 443));
}

#[test]
fn proxy_url_parsing_redacts_credentials_and_rejects_unsupported_schemes() {
    let parsed = parse_proxy_url("http://alice:s3cr%40t@proxy.corp.example:3128").unwrap();
    assert_eq!(parsed.host, "proxy.corp.example");
    assert_eq!(parsed.port, 3128);
    let auth = parsed.auth.as_ref().expect("proxy auth");
    let dbg = format!("{auth:?}");
    assert!(
        !dbg.contains("s3cr@t"),
        "proxy password leaked in Debug: {dbg}"
    );
    assert!(dbg.contains("<redacted>"));
    assert!(auth.header_value().starts_with("Basic "));

    let bare = parse_proxy_url("proxy.local:8080").unwrap();
    assert_eq!(bare.host, "proxy.local");
    assert_eq!(bare.port, 8080);

    let err = parse_proxy_url("socks5://proxy.local:1080")
        .unwrap_err()
        .to_string();
    assert!(err.contains("unsupported proxy scheme"));
}

#[test]
fn proxy_env_resolution_honors_upper_and_lowercase_and_no_proxy() {
    let mut env = crate::env::EnvGuard::new();
    clear_proxy_envs(&mut env);

    env.set("https_proxy", "http://lower.proxy:8080");
    let p = resolve_proxy_for(true, "api.github.com", 443)
        .unwrap()
        .expect("https_proxy");
    assert_eq!(p.host, "lower.proxy");
    assert_eq!(p.port, 8080);

    env.set("HTTPS_PROXY", "http://upper.proxy:8443");
    let p = resolve_proxy_for(true, "api.github.com", 443)
        .unwrap()
        .expect("HTTPS_PROXY precedence");
    assert_eq!(p.host, "upper.proxy");
    assert_eq!(p.port, 8443);

    env.set("no_proxy", "github.com");
    assert!(resolve_proxy_for(true, "api.github.com", 443)
        .unwrap()
        .is_none());

    env.remove("no_proxy");
    env.set("HTTP_PROXY", "http://plain.proxy:3128");
    let hp = resolve_proxy_for(false, "127.0.0.1", 9000)
        .unwrap()
        .expect("HTTP_PROXY");
    assert_eq!(hp.host, "plain.proxy");
    assert_eq!(hp.port, 3128);
}

#[test]
fn http_proxy_routes_requests_with_proxy_authorization_and_connect_tunnel_negotiation() {
    // 1. Test HTTP_PROXY forwarding for loopback HTTP target.
    let proxy_server = MockServer::start_with_headers(|req| {
        assert_eq!(req.method, "GET");
        assert!(
            req.path.starts_with("http://127.0.0.1:1/proxied"),
            "expected absolute-form URI, got: {}",
            req.path
        );
        assert!(
            req.headers
                .get("proxy-authorization")
                .is_some_and(|v| v.starts_with("Basic ")),
            "expected Proxy-Authorization header: {:?}",
            req.headers
        );
        (
            200,
            vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            "via-proxy".to_owned(),
        )
    });

    let proxy_addr = proxy_server.base_url.strip_prefix("http://").unwrap();
    let mut env = crate::env::EnvGuard::new();
    clear_proxy_envs(&mut env);
    env.set(
        "HTTP_PROXY",
        format!("http://user:proxy-secret@{proxy_addr}"),
    );

    let body = ForgeHttpClient
        .get_text(
            "http://127.0.0.1:1/proxied",
            None,
            "text/plain",
            &[],
            "test",
        )
        .expect("HTTP request through HTTP_PROXY");
    assert_eq!(body, "via-proxy");

    // 2. Test HTTP CONNECT tunnel negotiation (200 OK preserves subsequent stream bytes).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received_connect = Arc::new(Mutex::new(String::new()));
    let rec_bg = Arc::clone(&received_connect);
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap();
        *rec_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nTLS_BYTES")
            .unwrap();
        stream.flush().unwrap();
    });

    let mut client_stream = TcpStream::connect(addr).unwrap();
    let cfg = parse_proxy_url(&format!("http://corp:topsecret@{addr}")).unwrap();
    establish_connect_tunnel(&mut client_stream, "api.github.com", 443, &cfg)
        .expect("CONNECT 200 should succeed");
    let mut tail = [0u8; 9];
    client_stream.read_exact(&mut tail).unwrap();
    assert_eq!(
        &tail, b"TLS_BYTES",
        "CONNECT reader must not over-read tunneled bytes"
    );
    handle.join().unwrap();
    let req_text = received_connect.lock().unwrap().clone();
    assert!(req_text.starts_with("CONNECT api.github.com:443 HTTP/1.1\r\n"));
    assert!(req_text.contains("Proxy-Authorization: Basic "));

    // 3. Test CONNECT 407 failure never leaks proxy password.
    let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err_addr = err_listener.local_addr().unwrap();
    let err_handle = thread::spawn(move || {
        let (mut stream, _) = err_listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf);
        stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .unwrap();
    });
    let mut err_stream = TcpStream::connect(err_addr).unwrap();
    let err_cfg = parse_proxy_url(&format!("http://corp:ultra-secret-pass@{err_addr}")).unwrap();
    let err_msg = establish_connect_tunnel(&mut err_stream, "api.github.com", 443, &err_cfg)
        .unwrap_err()
        .to_string();
    err_handle.join().unwrap();
    assert!(err_msg.contains("407"), "{err_msg}");
    assert!(
        !err_msg.contains("ultra-secret-pass"),
        "proxy password leaked in error: {err_msg}"
    );
}

#[cfg(feature = "forge-https")]
#[test]
fn tls_ca_env_precedence_and_native_os_trust_store_loading() {
    let mut env = crate::env::EnvGuard::new();
    env.remove("ORD_FORGE_CA_BUNDLE");
    env.remove("PQVCS_CA_BUNDLE");
    env.remove("SSL_CERT_FILE");
    assert_eq!(resolve_ca_source(), CaSource::NativeOs);

    // Native OS trust store must load cleanly on Linux, macOS, and Windows runners.
    let cfg = cached_tls_config().expect("native OS root certificate store should load");
    let _ = cfg;

    env.set("SSL_CERT_FILE", "/tmp/ssl-cert.pem");
    assert_eq!(
        resolve_ca_source(),
        CaSource::ExplicitFile("/tmp/ssl-cert.pem".into())
    );

    env.set("PQVCS_CA_BUNDLE", "/tmp/pqvcs-ca.pem");
    assert_eq!(
        resolve_ca_source(),
        CaSource::ExplicitFile("/tmp/pqvcs-ca.pem".into())
    );

    env.set("ORD_FORGE_CA_BUNDLE", "/tmp/ord-ca.pem");
    assert_eq!(
        resolve_ca_source(),
        CaSource::ExplicitFile("/tmp/ord-ca.pem".into())
    );
}

#[cfg(not(feature = "forge-https"))]
#[test]
fn native_https_reports_feature_required_and_falls_back_to_cli_without_forge_https() {
    use super::http::native_transport_available;

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.remove("ORD_FORGE_API_BASE");
    assert!(
        !native_transport_available(),
        "native transport should be unavailable without forge-https and without http:// override"
    );

    let err = ForgeHttpClient
        .get_text(
            "https://api.github.com/repos/acme/app",
            None,
            "*/*",
            &[],
            "github",
        )
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("forge-https"),
        "expected error mentioning forge-https feature, got: {err}"
    );

    env.set("ORD_FORGE_API_BASE", "http://127.0.0.1:18080");
    assert!(
        native_transport_available(),
        "loopback http:// override should remain usable without forge-https"
    );

    // Even with a token set, CLI-backed adapters fall back to external CLI when
    // forge-https is disabled and no http:// override is active.
    env.remove("ORD_FORGE_API_BASE");
    env.set("GITHUB_TOKEN", "tok-present-in-env");
    env.set("ORD_GH", "/nonexistent/ord-gh-fallback-probe");
    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let cli_err = adapter_for(ForgeKind::GitHub)
        .view(&target, 1)
        .unwrap_err()
        .to_string();
    assert!(
        !cli_err.contains("forge-https"),
        "GitHub adapter should fall back to external gh CLI instead of failing on native HTTPS: {cli_err}"
    );
}

#[test]
fn retries_idempotent_get_and_head_with_retry_after_and_never_retries_mutations() {
    let get_429_attempts = Arc::new(AtomicUsize::new(0));
    let get_429_bg = Arc::clone(&get_429_attempts);
    let get_503_attempts = Arc::new(AtomicUsize::new(0));
    let get_503_bg = Arc::clone(&get_503_attempts);
    let get_403_ra_attempts = Arc::new(AtomicUsize::new(0));
    let get_403_ra_bg = Arc::clone(&get_403_ra_attempts);
    let head_503_attempts = Arc::new(AtomicUsize::new(0));
    let head_503_bg = Arc::clone(&head_503_attempts);

    let server =
        MockServer::start_with_headers(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/rate-limited") => {
                let n = get_429_bg.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    (
                        429,
                        vec![("Retry-After".to_owned(), "0".to_owned())],
                        r#"{"message":"slow down"}"#.to_owned(),
                    )
                } else {
                    (200, vec![], r#"{"ok":"after-429"}"#.to_owned())
                }
            }
            ("GET", "/transient-503") => {
                let n = get_503_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (
                        503,
                        vec![("Retry-After".to_owned(), "0".to_owned())],
                        "unavailable".to_owned(),
                    )
                } else {
                    (200, vec![], "recovered-503".to_owned())
                }
            }
            ("GET", "/rate-limited-403") => {
                let n = get_403_ra_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (
                        403,
                        vec![("Retry-After".to_owned(), "0".to_owned())],
                        r#"{"message":"secondary rate limit"}"#.to_owned(),
                    )
                } else {
                    (200, vec![], "recovered-403".to_owned())
                }
            }
            ("GET", "/forbidden-403") => (403, vec![], r#"{"message":"forbidden"}"#.to_owned()),
            ("HEAD", "/head-503") => {
                let n = head_503_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (
                        503,
                        vec![("Retry-After".to_owned(), "0".to_owned())],
                        String::new(),
                    )
                } else {
                    (200, vec![], String::new())
                }
            }
            ("POST" | "PATCH" | "PUT" | "DELETE", "/mutate") => (
                503,
                vec![("Retry-After".to_owned(), "0".to_owned())],
                r#"{"message":"busy"}"#.to_owned(),
            ),
            ("POST", "/redirect-307") => (
                307,
                vec![("Location".to_owned(), "/redirect-307-target".to_owned())],
                String::new(),
            ),
            ("POST", "/redirect-307-target") => {
                assert_eq!(req.body, r#"{"keep":true}"#);
                (200, vec![], r#"{"preserved":true}"#.to_owned())
            }
            other => panic!("unexpected retry test request: {other:?}"),
        });

    let mut env = crate::env::EnvGuard::new();
    clear_proxy_envs(&mut env);

    let r429 = ForgeHttpClient
        .get_text(
            &format!("{}/rate-limited", server.base_url),
            None,
            "application/json",
            &[],
            "test",
        )
        .expect("GET 429 with Retry-After should retry");
    assert_eq!(r429, r#"{"ok":"after-429"}"#);
    assert_eq!(get_429_attempts.load(Ordering::SeqCst), 3);

    let r503 = ForgeHttpClient
        .get_text(
            &format!("{}/transient-503", server.base_url),
            None,
            "text/plain",
            &[],
            "test",
        )
        .expect("GET 503 should retry");
    assert_eq!(r503, "recovered-503");

    let r403_ra = ForgeHttpClient
        .get_text(
            &format!("{}/rate-limited-403", server.base_url),
            None,
            "text/plain",
            &[],
            "test",
        )
        .expect("GET 403 with Retry-After should retry");
    assert_eq!(r403_ra, "recovered-403");

    let r403 = ForgeHttpClient
        .request(
            "GET",
            &format!("{}/forbidden-403", server.base_url),
            None,
            None,
            None,
            Some("application/json"),
            &[],
        )
        .unwrap();
    assert_eq!(r403.status, 403);
    assert_eq!(
        server
            .recorded()
            .iter()
            .filter(|r| r.path == "/forbidden-403")
            .count(),
        1,
        "403 without Retry-After must not be retried"
    );

    let head = ForgeHttpClient
        .request(
            "HEAD",
            &format!("{}/head-503", server.base_url),
            None,
            None,
            None,
            Some("*/*"),
            &[],
        )
        .expect("HEAD 503 should retry");
    assert_eq!(head.status, 200);
    assert_eq!(head_503_attempts.load(Ordering::SeqCst), 2);

    for method in ["POST", "PATCH", "PUT", "DELETE"] {
        let resp = ForgeHttpClient
            .request(
                method,
                &format!("{}/mutate", server.base_url),
                None,
                Some("{}"),
                Some("application/json"),
                Some("application/json"),
                &[],
            )
            .unwrap();
        assert_eq!(resp.status, 503);
        assert_eq!(
            server
                .recorded()
                .iter()
                .filter(|r| r.method == method && r.path == "/mutate")
                .count(),
            1,
            "{method} must never be retried"
        );
    }

    // 307 preserves POST method and body.
    let r307 = ForgeHttpClient
        .request(
            "POST",
            &format!("{}/redirect-307", server.base_url),
            None,
            Some(r#"{"keep":true}"#),
            Some("application/json"),
            Some("application/json"),
            &[],
        )
        .expect("307 should preserve POST and body");
    assert_eq!(r307.status, 200);
    assert_eq!(r307.body, r#"{"preserved":true}"#);
}

#[test]
fn retry_after_parses_delta_seconds_and_http_date_and_cross_origin_detection() {
    let now = UNIX_EPOCH + Duration::from_secs(1_445_412_470); // 2015-10-21 07:27:50 GMT
    assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
    assert_eq!(
        parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now),
        Some(Duration::from_secs(10))
    );

    let (resolved, same_origin) =
        resolve_and_validate_redirect("https://api.github.com/a/b", "../c?x=1").unwrap();
    assert_eq!(resolved, "https://api.github.com/c?x=1");
    assert!(same_origin);

    let (_, cross_origin) = resolve_and_validate_redirect(
        "https://api.github.com/a",
        "https://pipelines.actions.githubusercontent.com/log",
    )
    .unwrap();
    assert!(!cross_origin);
}

#[test]
fn git_http_proxy_fallback_is_used_when_env_vars_are_unset() {
    let cfg_path = std::env::temp_dir().join(format!(
        "ord-git-proxy-test-{}-{:?}.gitconfig",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(
        &cfg_path,
        "[http]\n\tproxy = http://git.proxy.internal:8088\n",
    )
    .expect("write gitconfig");

    let mut env = crate::env::EnvGuard::new();
    clear_proxy_envs(&mut env);
    env.remove("ORD_DISABLE_GIT_PROXY");
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_CONFIG_GLOBAL", cfg_path.to_string_lossy().as_ref());

    let resolved = resolve_proxy_for(true, "api.github.com", 443)
        .expect("resolve git http.proxy")
        .expect("git http.proxy should be picked up");
    assert_eq!(resolved.host, "git.proxy.internal");
    assert_eq!(resolved.port, 8088);

    // NO_PROXY still bypasses git http.proxy fallback.
    env.set("NO_PROXY", "github.com");
    assert!(resolve_proxy_for(true, "api.github.com", 443)
        .unwrap()
        .is_none());

    let _ = std::fs::remove_file(&cfg_path);
}

#[test]
fn follows_302_redirects_strips_cross_origin_auth_and_downloads_github_check_logs() {
    let log_server = MockServer::start_with_headers(|req| {
        assert!(
            !req.headers.contains_key("authorization"),
            "Authorization must be stripped on cross-origin redirect: {:?}",
            req.headers
        );
        assert!(
            !req.headers.contains_key("private-token"),
            "PRIVATE-TOKEN must be stripped on cross-origin redirect: {:?}",
            req.headers
        );
        assert_eq!(req.path, "/signed/job-42.log");
        (
            200,
            vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            "step 1: failed assertion\n".to_owned(),
        )
    });

    let signed_url = format!("{}/signed/job-42.log", log_server.base_url);
    let api_server = MockServer::start_with_headers(move |req| match req.path.as_str() {
        "/repos/acme/app/actions/jobs/999/logs" => {
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer gh-log-secret")
            );
            (
                302,
                vec![("Location".to_owned(), signed_url.clone())],
                String::new(),
            )
        }
        "/relative-start" => (
            301,
            vec![("Location".to_owned(), "final-target".to_owned())],
            String::new(),
        ),
        "/final-target" => {
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer gh-log-secret"),
                "same-origin redirect must preserve Authorization"
            );
            (
                200,
                vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                "same-origin-ok".to_owned(),
            )
        }
        other => panic!("unexpected redirect path: {other}"),
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITHUB_TOKEN", "gh-log-secret");
    env.set("ORD_FORGE_API_BASE", &api_server.base_url);
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let check = CheckStatus {
        name: "ci/test".to_owned(),
        state: "FAIL".to_owned(),
        bucket: "fail".to_owned(),
        url: "https://github.com/acme/app/actions/runs/1/job/999".to_owned(),
        job_id: Some("999".to_owned()),
        run_id: Some("1".to_owned()),
        required: Some(true),
    };
    let logs = adapter_for(ForgeKind::GitHub)
        .check_logs(&target, &check)
        .expect("check_logs should follow 302 redirect");
    assert_eq!(logs, "step 1: failed assertion\n");

    let auth = super::auth::ForgeAuth::Bearer("gh-log-secret".to_owned());
    let same = ForgeHttpClient
        .get_text(
            &format!("{}/relative-start", api_server.base_url),
            Some(&auth),
            "text/plain",
            &[("PRIVATE-TOKEN", "gl-tok")],
            "test",
        )
        .expect("same-origin relative redirect");
    assert_eq!(same, "same-origin-ok");
}

#[test]
fn redirect_rewrites_post_on_303_enforces_hop_limit_and_rejects_https_downgrade() {
    let server =
        MockServer::start_with_headers(|req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/submit") => (
                303,
                vec![("Location".to_owned(), "/result".to_owned())],
                String::new(),
            ),
            ("GET", "/result") => {
                assert!(req.body.is_empty(), "303 GET must drop POST body");
                (
                    200,
                    vec![("Content-Type".to_owned(), "application/json".to_owned())],
                    r#"{"ok":true}"#.to_owned(),
                )
            }
            ("GET", "/loop") => (
                302,
                vec![("Location".to_owned(), "/loop".to_owned())],
                String::new(),
            ),
            other => panic!("unexpected request: {other:?}"),
        });

    let mut env = crate::env::EnvGuard::new();
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    let resp = ForgeHttpClient
        .request(
            "POST",
            &format!("{}/submit", server.base_url),
            None,
            Some(r#"{"a":1}"#),
            Some("application/json"),
            Some("application/json"),
            &[],
        )
        .expect("303 redirect should rewrite POST to GET");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, r#"{"ok":true}"#);

    let loop_err = ForgeHttpClient
        .get_text(
            &format!("{}/loop", server.base_url),
            None,
            "*/*",
            &[],
            "test",
        )
        .unwrap_err()
        .to_string();
    assert!(
        loop_err.contains("redirect limit exceeded"),
        "expected redirect limit error, got: {loop_err}"
    );
    assert_eq!(
        server
            .recorded()
            .iter()
            .filter(|r| r.path == "/loop")
            .count(),
        6,
        "should execute 1 initial request + 5 redirect hops before failing"
    );

    let downgrade_err = resolve_and_validate_redirect(
        "https://api.github.com/repos/acme/app/actions/jobs/1/logs",
        "http://127.0.0.1:8080/logs",
    )
    .unwrap_err()
    .to_string();
    assert!(
        downgrade_err.contains("HTTPS to HTTP redirect downgrade"),
        "expected downgrade rejection, got: {downgrade_err}"
    );
}
