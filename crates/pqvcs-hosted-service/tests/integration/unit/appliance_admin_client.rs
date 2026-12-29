use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, remote_export_audit, AdminAuthConfig, BootstrapOptions,
    OidcExchangeServer, RemoteAdminClientConfig,
};

use super::appliance::random_bytes;

#[test]
fn admin_client_rejects_crlf_control_chars_and_whitespace_before_connecting() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let stop_bg = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(_) => {
                    accepted_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let base_endpoint = format!("https://{addr}");

    let bad_tokens = [
        "tok-canary\r\nX-Injected-Token: marker-1",
        "tok-canary\nX-Injected-Token: marker-2",
        "tok-canary\rX-Injected-Token: marker-3",
        "tok-canary\0hidden",
        "tok-canary\x7fdel",
        "tok-canary\x07bell",
        "tok canary",
        "tok\tcanary",
    ];
    for bad_tok in bad_tokens {
        let cfg = RemoteAdminClientConfig {
            admin_endpoint: base_endpoint.clone(),
            ca_cert_file: None,
            operator_credentials_file: None,
            admin_token: Some(bad_tok.to_owned()),
            server_name: None,
        };
        let err = remote_export_audit(&cfg, None)
            .expect_err(&format!("expected error for bad token {bad_tok:?}"));
        assert!(
            err.contains("admin token"),
            "unexpected error for bad token {bad_tok:?}: {err}"
        );
        assert!(
            !err.contains("tok-canary") && !err.contains("X-Injected-Token"),
            "error message must not echo raw admin token: {err}"
        );
    }

    let bad_endpoints = [
        format!("https://{addr}/base\r\nX-Injected-Path: marker-2"),
        format!("https://{addr}/base\nX-Injected-Path: marker-3"),
        format!("https://{addr}/base\0null"),
        format!("https://{addr}/base\x7fdel"),
        format!("https://{addr}/base path"),
        format!("https://{addr}/base?query=1"),
        format!("https://{addr}/base#frag"),
        format!("https://{addr}?query=1"),
        format!("https://{addr}#frag"),
        format!("https://user:pass@{addr}"),
        format!("https://127.0.0.1 {addr}"),
        "https://127.0.0.1\r\nHost: evil.example:443".to_owned(),
        "https://".to_owned(),
        "https:///path-only".to_owned(),
        "https://[]".to_owned(),
    ];
    for bad_ep in bad_endpoints {
        let cfg = RemoteAdminClientConfig {
            admin_endpoint: bad_ep.clone(),
            ca_cert_file: None,
            operator_credentials_file: None,
            admin_token: Some("clean-token".to_owned()),
            server_name: None,
        };
        let err = remote_export_audit(&cfg, None)
            .expect_err(&format!("expected error for bad endpoint {bad_ep:?}"));
        assert!(
            err.contains("--admin-endpoint") || err.contains("jwks_uri"),
            "unexpected error for bad endpoint {bad_ep:?}: {err}"
        );
    }

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "validation must reject malformed admin inputs before opening any TCP connection"
    );
}

#[test]
fn admin_client_accepts_trimmed_env_newlines_and_base_paths() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-admin-valid-trim-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ops-cli", "clean-admin-secret-99")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");

    // Leading/trailing whitespace and newlines (common from env files) must remain tolerated.
    let cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("  https://{}/  \r\n", server.addr()),
        ca_cert_file: Some(out.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("  clean-admin-secret-99\r\n".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let _first = remote_export_audit(&cfg, None).expect("trimmed endpoint and token succeed");
    let exported = remote_export_audit(&cfg, None).expect("second audit export succeeds");
    assert!(
        exported.contains("audit-export"),
        "expected recorded audit-export event in exported JSONL, got: {exported}"
    );

    // A clean HTTPS URL with an optional base path passes validation and reaches the server
    // (returning HTTP 404 from the appliance server since /prefix/v1/admin/audit is unrouted).
    let base_path_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://{}/prefix/", server.addr()),
        ca_cert_file: Some(out.ca_cert_der),
        operator_credentials_file: None,
        admin_token: Some("clean-admin-secret-99".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let err = remote_export_audit(&base_path_cfg, None).expect_err("unrouted prefix returns 404");
    assert!(
        err.contains("HTTP 404"),
        "expected clean base path to pass validation and hit server (404), got: {err}"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
