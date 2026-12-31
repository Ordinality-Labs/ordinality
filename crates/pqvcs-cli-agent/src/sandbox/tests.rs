use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::env::build_scrubbed_env;
use super::macos::generate_seatbelt_profile;
use super::proxy::{host_is_allowed, AllowlistProxy};
use super::{
    extract_concrete_deny_paths, probe_sandbox_backend, SandboxBackend, SandboxConfig,
    FORCE_SANDBOX_UNAVAILABLE_ENV,
};
use crate::error::CliError;

fn sample_config(mode: SandboxMode, network: NetworkPolicy) -> SandboxConfig {
    SandboxConfig {
        mode,
        network,
        network_allowlist: vec!["api.anthropic.com:443".to_owned()],
        workspace_root: PathBuf::from("/tmp/repo-work"),
        repo_dir: PathBuf::from("/tmp/repo-work/.ord"),
        git_dir: None,
        key_store_dir: PathBuf::from("/home/user/.config/ord/keys"),
        deny_paths: vec![PathBuf::from("/tmp/repo-work/secrets")],
        allow_read: vec![PathBuf::from("/opt/toolchain")],
        allow_write: vec![PathBuf::from("/tmp/shared-cache")],
        allow_env: vec!["CUSTOM_SAFE_VAR".to_owned()],
        temp_dir: PathBuf::from("/tmp/ord-agent-tmp-test"),
        budget: Default::default(),
    }
}

#[test]
fn concrete_deny_paths_extracts_static_and_subtree_patterns_only() {
    let root = PathBuf::from("/repo");
    let patterns = vec![
        "secrets/key.pem".to_owned(),
        "src/secrets/**".to_owned(),
        "keys/*".to_owned(),
        "**/*.env".to_owned(),
        "src/*/private".to_owned(),
    ];
    let concrete = extract_concrete_deny_paths(&root, &patterns);
    assert_eq!(
        concrete,
        vec![
            PathBuf::from("/repo/secrets/key.pem"),
            PathBuf::from("/repo/src/secrets"),
            PathBuf::from("/repo/keys"),
        ]
    );
}

#[test]
fn env_scrubber_strips_host_secrets_unless_explicitly_allowlisted() {
    let mut guard = EnvGuard::new();
    guard.set("AWS_SECRET_ACCESS_KEY", "super-secret-aws");
    guard.set("GITHUB_TOKEN", "ghp_secret_token");
    guard.set("CUSTOM_SAFE_VAR", "safe-value");
    guard.set("PATH", "/usr/bin:/bin");

    let scrubbed = build_scrubbed_env(
        SandboxMode::Strict,
        &["CUSTOM_SAFE_VAR".to_owned()],
        &PathBuf::from("/tmp/sb-tmp"),
        &PathBuf::from("/tmp/sb-ws"),
        Some("127.0.0.1:43210"),
    );

    assert!(scrubbed.iter().all(|(k, _)| k != "AWS_SECRET_ACCESS_KEY"));
    assert!(scrubbed.iter().all(|(k, _)| k != "GITHUB_TOKEN"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "CUSTOM_SAFE_VAR" && v == "safe-value"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:43210"));
}

#[test]
fn seatbelt_profile_confines_writes_blocks_keystore_and_controls_network() {
    let cfg = sample_config(SandboxMode::Strict, NetworkPolicy::Off);
    let profile = generate_seatbelt_profile(&cfg, None);
    assert!(profile.contains("(deny default)"));
    assert!(
        profile.contains("(deny file-read* file-write* (subpath \"/home/user/.config/ord/keys\"))")
    );
    assert!(profile.contains("(deny file-read* file-write* (subpath \"/tmp/repo-work/secrets\"))"));
    assert!(profile.contains("(subpath \"/tmp/repo-work\")"));
    assert!(profile.contains("(subpath \"/tmp/shared-cache\")"));
    assert!(profile.contains("(deny network*)"));

    let allow_cfg = sample_config(SandboxMode::Workspace, NetworkPolicy::Allowlist);
    let allow_profile = generate_seatbelt_profile(&allow_cfg, Some(45678));
    assert!(allow_profile.contains("(allow file-read*)"));
    assert!(allow_profile.contains("(allow network-outbound (remote ip \"localhost:45678\"))"));
}

#[test]
fn probe_sandbox_backend_fails_closed_when_forced_unavailable() {
    let mut guard = EnvGuard::new();
    guard.set(FORCE_SANDBOX_UNAVAILABLE_ENV, "1");

    let err = probe_sandbox_backend(SandboxMode::Strict, NetworkPolicy::Off).unwrap_err();
    assert!(matches!(
        err,
        CliError::SandboxUnavailable { mode: "strict", .. }
    ));
    assert!(err.to_string().contains("--sandbox off"));

    assert_eq!(
        probe_sandbox_backend(SandboxMode::Off, NetworkPolicy::Off).unwrap(),
        SandboxBackend::None
    );
}

#[test]
fn allowlist_proxy_rejects_unlisted_hosts_with_403() {
    assert!(host_is_allowed(
        &["api.anthropic.com:443".to_owned(), "example.org".to_owned()],
        "API.ANTHROPIC.COM",
        443
    ));
    assert!(!host_is_allowed(
        &["api.anthropic.com:443".to_owned()],
        "api.anthropic.com",
        80
    ));
    assert!(host_is_allowed(
        &["example.org".to_owned()],
        "example.org",
        8443
    ));

    let proxy = AllowlistProxy::start(vec!["api.anthropic.com:443".to_owned()]).unwrap();
    let mut stream = TcpStream::connect(proxy.addr_string()).unwrap();
    stream
        .write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
}
