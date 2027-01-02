use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::env::{build_scrubbed_env, build_scrubbed_env_windows};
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

#[test]
fn seatbelt_profile_places_key_store_deny_after_broad_allow_rules() {
    for mode in [SandboxMode::Workspace, SandboxMode::Strict] {
        let cfg = sample_config(mode, NetworkPolicy::Off);
        let profile = generate_seatbelt_profile(&cfg, None);

        let allow_read_pos = profile
            .find("(allow file-read*")
            .expect("expected allow file-read* rule");
        let allow_write_pos = profile
            .find("(allow file-write*")
            .expect("expected allow file-write* rule");
        let deny_key_pos = profile
            .find("(deny file-read* file-write* (subpath \"/home/user/.config/ord/keys\"))")
            .expect("expected key_store_dir deny rule");
        let deny_secret_pos = profile
            .find("(deny file-read* file-write* (subpath \"/tmp/repo-work/secrets\"))")
            .expect("expected deny_paths deny rule");

        assert!(
            deny_key_pos > allow_read_pos && deny_key_pos > allow_write_pos,
            "key_store_dir deny must appear after allow rules for Seatbelt last-match-wins:\n{profile}"
        );
        assert!(
            deny_secret_pos > allow_read_pos && deny_secret_pos > allow_write_pos,
            "deny_paths deny must appear after allow rules for Seatbelt last-match-wins:\n{profile}"
        );
    }
}

#[cfg(unix)]
#[test]
fn seatbelt_canonicalizes_symlinked_paths_including_nonexistent_children() {
    use std::os::unix::fs::symlink;

    use super::macos::canonicalize_for_seatbelt;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let base =
        std::env::temp_dir().join(format!("ord-seatbelt-symlink-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let real_root = std::fs::canonicalize(&base).unwrap().join("real");
    let link_root = base.join("link");
    std::fs::create_dir_all(real_root.join("work/.ord")).unwrap();
    std::fs::create_dir_all(real_root.join("git")).unwrap();
    std::fs::create_dir_all(real_root.join("keys")).unwrap();
    std::fs::create_dir_all(real_root.join("extra-rw")).unwrap();
    symlink(&real_root, &link_root).unwrap();

    let symlinked_work = link_root.join("work");
    let canonical_work = real_root.join("work");
    assert_eq!(canonicalize_for_seatbelt(&symlinked_work), canonical_work);

    let nonexistent_via_link = link_root.join("future-dir/nested/secret.key");
    let expected_nonexistent = real_root.join("future-dir/nested/secret.key");
    assert_eq!(
        canonicalize_for_seatbelt(&nonexistent_via_link),
        expected_nonexistent
    );

    let cfg = SandboxConfig {
        mode: SandboxMode::Workspace,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: symlinked_work,
        repo_dir: link_root.join("work/.ord"),
        git_dir: Some(link_root.join("git")),
        key_store_dir: link_root.join("keys"),
        deny_paths: vec![nonexistent_via_link],
        allow_read: Vec::new(),
        allow_write: vec![link_root.join("extra-rw")],
        allow_env: Vec::new(),
        temp_dir: link_root.join("tmp-run"),
        budget: Default::default(),
    };
    let profile = generate_seatbelt_profile(&cfg, None);

    let canon_work_str = canonical_work.to_string_lossy();
    let canon_git_str = real_root.join("git").to_string_lossy().into_owned();
    let canon_keys_str = real_root.join("keys").to_string_lossy().into_owned();
    let canon_extra_str = real_root.join("extra-rw").to_string_lossy().into_owned();
    let canon_tmp_str = real_root.join("tmp-run").to_string_lossy().into_owned();
    let canon_deny_str = expected_nonexistent.to_string_lossy().into_owned();

    assert!(
        profile.contains(&format!("(subpath \"{canon_work_str}\")")),
        "missing canonical workspace_root in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_git_str}\")")),
        "missing canonical git_dir in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_extra_str}\")")),
        "missing canonical allow_write in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_tmp_str}\")")),
        "missing canonical nonexistent temp_dir in profile:\n{profile}"
    );

    let allow_read_pos = profile.find("(allow file-read*)").unwrap();
    let deny_keys_rule = format!("(deny file-read* file-write* (subpath \"{canon_keys_str}\"))");
    let deny_keys_pos = profile
        .find(&deny_keys_rule)
        .unwrap_or_else(|| panic!("missing canonical key_store_dir deny rule:\n{profile}"));
    assert!(
        deny_keys_pos > allow_read_pos,
        "canonical key_store_dir deny must come after (allow file-read*):\n{profile}"
    );

    let deny_future_rule = format!("(deny file-read* file-write* (subpath \"{canon_deny_str}\"))");
    assert!(
        profile.contains(&deny_future_rule),
        "missing canonical nonexistent deny_path rule:\n{profile}"
    );
}

#[test]
fn windows_env_scrubber_preserves_localappdata_and_scrubs_ord_key_dir() {
    let mut guard = EnvGuard::new();
    guard.set("LOCALAPPDATA", r"C:\Users\alice\AppData\Local");
    guard.set("USERPROFILE", r"C:\Users\alice");
    guard.set("SYSTEMROOT", r"C:\Windows");
    guard.set("WINDIR", r"C:\Windows");
    guard.set("COMSPEC", r"C:\Windows\System32\cmd.exe");
    guard.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    guard.set("ORD_KEY_DIR", r"C:\Users\alice\private-keys");
    guard.set("AWS_SECRET_ACCESS_KEY", "super-secret-aws");

    let scrubbed = build_scrubbed_env_windows(
        SandboxMode::Workspace,
        &[],
        &PathBuf::from(r"C:\Temp\ord-run"),
        &PathBuf::from(r"C:\Work\repo"),
        None,
    );

    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "LOCALAPPDATA" && v == r"C:\Users\alice\AppData\Local"),
        "LOCALAPPDATA must be preserved for default_key_dir(): {scrubbed:?}"
    );
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "USERPROFILE" && v == r"C:\Users\alice"),
        "USERPROFILE must be preserved in workspace mode: {scrubbed:?}"
    );
    assert!(scrubbed.iter().any(|(k, _)| k == "SYSTEMROOT"));
    assert!(scrubbed.iter().any(|(k, _)| k == "WINDIR"));
    assert!(scrubbed.iter().any(|(k, _)| k == "COMSPEC"));
    assert!(scrubbed.iter().any(|(k, _)| k == "PATHEXT"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "TEMP" && v == r"C:\Temp\ord-run"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "TMP" && v == r"C:\Temp\ord-run"));
    assert!(
        scrubbed
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("ORD_KEY_DIR")),
        "ORD_KEY_DIR must remain scrubbed: {scrubbed:?}"
    );
    assert!(
        scrubbed
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("AWS_SECRET_ACCESS_KEY")),
        "host secrets must remain scrubbed: {scrubbed:?}"
    );

    // Verify case-insensitive deduplication when allow_env specifies a different casing.
    guard.set("localappdata", r"C:\Override\Local");
    let deduped = build_scrubbed_env_windows(
        SandboxMode::Workspace,
        &["localappdata".to_owned()],
        &PathBuf::from(r"C:\Temp\ord-run"),
        &PathBuf::from(r"C:\Work\repo"),
        None,
    );
    let localappdata_entries: Vec<_> = deduped
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("LOCALAPPDATA"))
        .collect();
    assert_eq!(
        localappdata_entries.len(),
        1,
        "expected case-insensitive deduplication of LOCALAPPDATA: {deduped:?}"
    );
    assert_eq!(localappdata_entries[0].1, r"C:\Override\Local");
}

mod windows;

#[cfg(unix)]
#[test]
fn allowlist_proxy_unix_socket_enforces_0600_allowlist_and_cleans_up_on_drop() {
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::thread;

    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_thread = thread::spawn(move || {
        if let Ok((mut conn, _)) = echo_listener.accept() {
            let mut buf = [0u8; 32];
            if let Ok(n) = conn.read(&mut buf) {
                let _ = conn.write_all(&buf[..n]);
            }
        }
    });

    let dir = std::env::temp_dir().join(format!("ord-uproxy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("p.sock");

    let proxy =
        AllowlistProxy::start_unix(vec![format!("127.0.0.1:{echo_port}")], sock_path.clone())
            .unwrap();
    assert_eq!(proxy.socket_path(), Some(sock_path.as_path()));

    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "Unix proxy socket must have 0600 permissions");

    // Non-allowlisted host must be rejected with 403 Forbidden.
    let mut denied = UnixStream::connect(&sock_path).unwrap();
    denied
        .write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
        .unwrap();
    let mut denied_resp = String::new();
    let _ = denied.read_to_string(&mut denied_resp);
    assert!(
        denied_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 Forbidden, got: {denied_resp}"
    );

    // Allowlisted host must tunnel cleanly.
    let mut allowed = UnixStream::connect(&sock_path).unwrap();
    let req =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    allowed.write_all(req.as_bytes()).unwrap();
    let mut hdr = [0u8; 64];
    let n = allowed.read(&mut hdr).unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr[..n]);
    assert!(
        hdr_str.starts_with("HTTP/1.1 200 Connection Established"),
        "expected 200 Connection Established, got: {hdr_str}"
    );
    allowed.write_all(b"ORD_UNIX_BRIDGE_PING").unwrap();
    let mut echoed = [0u8; 32];
    let en = allowed.read(&mut echoed).unwrap();
    assert_eq!(&echoed[..en], b"ORD_UNIX_BRIDGE_PING");

    drop(allowed);
    let _ = echo_thread.join();
    drop(proxy);
    assert!(
        !sock_path.exists(),
        "Unix proxy socket file must be removed when AllowlistProxy drops"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn prepare_unix_socket_path_respects_sun_path_limit_with_fallback() {
    use std::os::unix::ffi::OsStrExt as _;

    use super::linux_net::prepare_unix_socket_path;

    let run = [0xABu8; 16];
    let short_dir = PathBuf::from("/tmp/ord-short");
    let (short_sock, fallback) =
        prepare_unix_socket_path(&short_dir, &run, SandboxMode::Strict).unwrap();
    assert_eq!(short_sock, short_dir.join("p.sock"));
    assert!(fallback.is_none());
    assert!(short_sock.as_os_str().as_bytes().len() <= 100);

    let long_dir = PathBuf::from(format!("/tmp/{}", "a".repeat(120)));
    let (fallback_sock, fallback_dir) =
        prepare_unix_socket_path(&long_dir, &run, SandboxMode::Strict).unwrap();
    assert!(fallback_sock.as_os_str().as_bytes().len() <= 100);
    let dir = fallback_dir.expect("expected short fallback directory for long temp_dir");
    assert!(dir.is_dir());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_allowlist_isolates_netns_blocks_direct_canary_and_allows_proxy_connect() {
    use std::ffi::{OsStr, OsString};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::spawn_sandboxed;
    use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};

    let Ok(backend) = probe_sandbox_backend(SandboxMode::Strict, NetworkPolicy::Allowlist) else {
        // CI containers may block unprivileged CLONE_NEWUSER via seccomp.
        return;
    };
    let Some(python) = crate::executable::find_on_path(OsStr::new("python3")) else {
        return;
    };

    // Canary TCP listener on host loopback (NOT in allowlist).
    let canary_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let canary_port = canary_listener.local_addr().unwrap().port();
    canary_listener.set_nonblocking(true).unwrap();
    let canary_hit = Arc::new(AtomicBool::new(false));
    let canary_stop = Arc::new(AtomicBool::new(false));
    let canary_hit_bg = Arc::clone(&canary_hit);
    let canary_stop_bg = Arc::clone(&canary_stop);
    let canary_thread = thread::spawn(move || {
        while !canary_stop_bg.load(Ordering::Relaxed) {
            match canary_listener.accept() {
                Ok(_) => {
                    canary_hit_bg.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Canary UDP listener on host loopback (NOT in allowlist).
    let canary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let canary_udp_port = canary_udp.local_addr().unwrap().port();
    canary_udp.set_nonblocking(true).unwrap();
    let canary_udp_hit = Arc::new(AtomicBool::new(false));
    let canary_udp_hit_bg = Arc::clone(&canary_udp_hit);
    let canary_udp_stop_bg = Arc::clone(&canary_stop);
    let canary_udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !canary_udp_stop_bg.load(Ordering::Relaxed) {
            match canary_udp.recv_from(&mut buf) {
                Ok((n, _)) if n > 0 => {
                    canary_udp_hit_bg.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Allowlisted listener on host loopback (IN allowlist).
    let allowed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed_listener.local_addr().unwrap().port();
    allowed_listener.set_nonblocking(true).unwrap();
    let allowed_stop = Arc::new(AtomicBool::new(false));
    let allowed_stop_bg = Arc::clone(&allowed_stop);
    let allowed_thread = thread::spawn(move || {
        while !allowed_stop_bg.load(Ordering::Relaxed) {
            match allowed_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.write_all(b"ORD_ALLOWED_OK");
                    let _ = conn.flush();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let base = std::env::temp_dir().join(format!("ord-netns-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    let repo_dir = workspace.join(".ord");
    let key_store = base.join("keys");
    let temp_dir = base.join("tmp");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&key_store).unwrap();
    std::fs::create_dir_all(&temp_dir).unwrap();

    let cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Allowlist,
        network_allowlist: vec![format!("127.0.0.1:{allowed_port}")],
        workspace_root: workspace.clone(),
        repo_dir,
        git_dir: None,
        key_store_dir: key_store,
        deny_paths: Vec::new(),
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir,
        budget: BlastRadiusBudget::default(),
    };

    let py_script = format!(
        r#"
import os, socket, sys, urllib.parse

canary_port = {canary_port}
canary_udp_port = {canary_udp_port}
allowed_port = {allowed_port}

# 1. Direct TCP to host canary MUST fail inside isolated netns.
try:
    s = socket.create_connection(("127.0.0.1", canary_port), timeout=2)
    s.sendall(b"ORD_ALLOWLIST_BYPASS_CANARY")
    s.close()
    sys.stderr.write("ERROR: direct connection to canary succeeded!\n")
    sys.exit(10)
except OSError:
    pass

# 2. Direct TCP even to allowlisted host port MUST fail (must go via proxy).
try:
    s = socket.create_connection(("127.0.0.1", allowed_port), timeout=2)
    s.close()
    sys.stderr.write("ERROR: direct connection to allowed_port bypassed proxy!\n")
    sys.exit(11)
except OSError:
    pass

# 2b. Direct UDP to host loopback canary and external DNS MUST NOT escape isolated netns.
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    u.sendto(b"ORD_UDP_BYPASS_CANARY", ("127.0.0.1", canary_udp_port))
except OSError:
    pass
try:
    u.sendto(b"ORD_DNS_PROBE", ("1.1.1.1", 53))
    sys.stderr.write("ERROR: direct external UDP/DNS send succeeded!\n")
    sys.exit(12)
except OSError:
    pass
finally:
    u.close()

# 3. HTTP_PROXY must be set and reachable inside the isolated netns.
proxy_url = os.environ.get("HTTP_PROXY", "")
parsed = urllib.parse.urlparse(proxy_url)
assert parsed.hostname == "127.0.0.1" and parsed.port, f"unexpected HTTP_PROXY: {{proxy_url!r}}"

# 4. Proxy CONNECT to non-allowlisted canary MUST return 403 Forbidden.
s = socket.create_connection((parsed.hostname, parsed.port), timeout=5)
s.sendall(f"CONNECT 127.0.0.1:{{canary_port}} HTTP/1.1\r\nHost: 127.0.0.1:{{canary_port}}\r\n\r\n".encode())
resp = s.recv(256)
s.close()
assert resp.startswith(b"HTTP/1.1 403 Forbidden"), f"expected 403, got {{resp!r}}"

# 5. Proxy CONNECT to allowlisted host MUST succeed and tunnel data.
s = socket.create_connection((parsed.hostname, parsed.port), timeout=5)
s.sendall(f"CONNECT 127.0.0.1:{{allowed_port}} HTTP/1.1\r\nHost: 127.0.0.1:{{allowed_port}}\r\n\r\n".encode())
resp = s.recv(256)
assert resp.startswith(b"HTTP/1.1 200 Connection Established"), f"expected 200, got {{resp!r}}"
marker = resp.split(b"\r\n\r\n", 1)[1]
while len(marker) < len(b"ORD_ALLOWED_OK"):
    chunk = s.recv(64)
    if not chunk:
        break
    marker += chunk
s.close()
assert marker == b"ORD_ALLOWED_OK", f"expected ORD_ALLOWED_OK, got {{marker!r}}"
"#
    );

    let run = [0x42u8; 16];
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let mut sandboxed = spawn_sandboxed(
        python.as_os_str(),
        &[OsString::from("-c"), OsString::from(py_script)],
        &run,
        secret,
        ScopeViolationAction::Revert,
        Some(workspace.as_path()),
        &cfg,
        backend,
    )
    .expect("spawn_sandboxed should succeed in allowlist mode");

    let status = sandboxed.wait().unwrap();
    drop(sandboxed);

    thread::sleep(Duration::from_millis(50));
    canary_stop.store(true, Ordering::Relaxed);
    allowed_stop.store(true, Ordering::Relaxed);
    let _ = canary_thread.join();
    let _ = canary_udp_thread.join();
    let _ = allowed_thread.join();
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        !canary_hit.load(Ordering::SeqCst),
        "host canary listener must never receive a connection from allowlist sandbox"
    );
    assert!(
        !canary_udp_hit.load(Ordering::SeqCst),
        "host UDP canary listener must never receive a datagram from allowlist sandbox"
    );
    assert!(
        status.success(),
        "allowlist netns verification child exited with {status}"
    );
}

#[cfg(target_os = "linux")]
mod linux_run;
