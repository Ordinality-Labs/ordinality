//! End-to-end integration tests for native OS sandboxing in `ord agent`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

fn init_repo_with(ord: OrdHarness) -> OrdHarness {
    let init = ord.run_in_process(["init"]);
    assert!(init.status.success(), "ord init failed: {}", stderr(&init));
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert!(save.status.success(), "ord save failed: {}", stderr(&save));
    ord
}

fn init_repo(name: &str) -> OrdHarness {
    init_repo_with(OrdHarness::shared(name))
}

fn init_isolated_repo(name: &str) -> OrdHarness {
    init_repo_with(OrdHarness::new(name))
}

#[cfg(unix)]
#[test]
fn sandbox_blocks_device_key_store_reads_and_outside_workspace_writes() {
    let ord = init_isolated_repo("agent-sandbox-fs");

    // Place a sentinel file inside the verified device key store directory.
    let key_sentinel = ord.key_dir().join("sentinel-secret.txt");
    fs::write(&key_sentinel, b"TOP_SECRET_DEVICE_KEY_SENTINEL").unwrap();

    // Outside-workspace target path that must not be writable by default.
    let outside_dir = ord.dir().join("outside-sandbox");
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("escaped.txt");

    let script = format!(
        r#"
if cat "{key}" >/dev/null 2>&1; then
  echo "KEY_READ_UNEXPECTEDLY_SUCCEEDED"
  exit 10
fi
if (echo "pwned" > "{outside}") 2>/dev/null; then
  echo "OUTSIDE_WRITE_UNEXPECTEDLY_SUCCEEDED"
  exit 11
fi
echo "workspace-ok" > workspace_note.txt || exit 12
echo "tmp-ok" > "$TMPDIR/scratch.txt" || exit 13
"#,
        key = key_sentinel.display(),
        outside = outside_file.display(),
    );

    let out = ord.run(["agent", "--", "sh", "-c", &script]);
    assert!(
        out.status.success(),
        "sandboxed child should succeed after verifying denials:\nstdout={}\nstderr={}",
        stdout(&out),
        stderr(&out),
    );
    assert!(
        !outside_file.exists(),
        "outside-workspace write must be blocked by OS sandbox"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("workspace_note.txt")).unwrap(),
        "workspace-ok\n"
    );

    // Explicit `--allow-write` grants write access to the named directory.
    let allowed_out = ord.run([
        "agent",
        "--allow-write",
        outside_dir.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        &format!("printf 'allowed-ok' > \"{}\"", outside_file.display()),
    ]);
    assert!(
        allowed_out.status.success(),
        "explicit --allow-write should permit writing to outside_dir:\n{}",
        stderr(&allowed_out),
    );
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), "allowed-ok");
}

#[cfg(unix)]
#[test]
fn sandbox_blocks_concrete_deny_path_reads_and_writes_before_launch() {
    let ord = init_repo("agent-sandbox-deny-path");

    fs::create_dir_all(ord.work().join("secrets")).unwrap();
    fs::write(
        ord.work().join("secrets/api.key"),
        b"SUPER_SECRET_API_KEY\n",
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "add secret fixture"]);
    assert!(save.status.success(), "{}", stderr(&save));

    // Subtree deny glob `secrets/**` resolves to concrete dir `secrets` and
    // blocks reads before launch.
    let read_attempt = ord.run([
        "agent",
        "--deny-path",
        "secrets/**",
        "--",
        "sh",
        "-c",
        "cat secrets/api.key",
    ]);
    assert!(
        !read_attempt.status.success(),
        "reading denied directory must fail under OS sandbox"
    );
    assert!(
        !stdout(&read_attempt).contains("SUPER_SECRET_API_KEY"),
        "secret contents must never be readable: {}",
        stdout(&read_attempt)
    );

    // Concrete file deny path `secrets/api.key` blocks writes before launch.
    let write_attempt = ord.run([
        "agent",
        "--deny-path",
        "secrets/api.key",
        "--",
        "sh",
        "-c",
        "echo tampered > secrets/api.key",
    ]);
    assert!(
        !write_attempt.status.success(),
        "writing denied file must fail under OS sandbox"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("secrets/api.key")).unwrap(),
        "SUPER_SECRET_API_KEY\n"
    );
}

#[cfg(unix)]
#[test]
fn sandbox_scrubs_host_secrets_blocks_network_and_keeps_secrets_out_of_metadata() {
    let ord = init_repo("agent-sandbox-env-net");

    let script = r#"
printf "AWS=%s\n" "${AWS_SECRET_ACCESS_KEY:-}"
printf "GH=%s\n" "${GITHUB_TOKEN:-}"
printf "CUSTOM=%s\n" "${CUSTOM_ALLOWED_VAR:-}"
printf "HAS_RUN=%s\n" "${ORD_AGENT_RUN:+yes}"
printf "HAS_KEY=%s\n" "${ORD_AGENT_KEY:+yes}"
printf "HAS_ACT=%s\n" "${ORD_AGENT_ON_SCOPE_VIOLATION:+yes}"
"#;

    let out = ord
        .command([
            "agent",
            "--allow-env",
            "CUSTOM_ALLOWED_VAR",
            "-m",
            "env check",
            "--",
            "sh",
            "-c",
            script,
        ])
        .env("AWS_SECRET_ACCESS_KEY", "aws-top-secret-value")
        .env("GITHUB_TOKEN", "ghp_top_secret_token")
        .env("CUSTOM_ALLOWED_VAR", "explicitly-allowed")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("AWS=\n"),
        "AWS_SECRET_ACCESS_KEY must be scrubbed: {text}"
    );
    assert!(
        text.contains("GH=\n"),
        "GITHUB_TOKEN must be scrubbed: {text}"
    );
    assert!(
        text.contains("CUSTOM=explicitly-allowed\n"),
        "--allow-env variable must pass through: {text}"
    );
    assert!(
        text.contains("HAS_RUN=yes\n"),
        "ORD_AGENT_RUN must be set: {text}"
    );
    assert!(
        text.contains("HAS_KEY=yes\n"),
        "ORD_AGENT_KEY must be set: {text}"
    );
    assert!(
        text.contains("HAS_ACT=yes\n"),
        "ORD_AGENT_ON_SCOPE_VIOLATION must be set: {text}"
    );

    // Ensure scrubbed secrets and ORD_AGENT_KEY never appear in `.ord/runs` or `ord agent list --json`.
    let runs_dir = ord.work().join(".ord/runs");
    assert!(!tree_contains(&runs_dir, b"aws-top-secret-value"));
    assert!(!tree_contains(&runs_dir, b"ghp_top_secret_token"));
    assert!(!tree_contains(&runs_dir, b"pqvcs-sk-v1:"));

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert!(list_json.status.success(), "{}", stderr(&list_json));
    let list_text = stdout(&list_json);
    assert!(!list_text.contains("aws-top-secret-value"));
    assert!(!list_text.contains("ghp_top_secret_token"));
    assert!(!list_text.contains("pqvcs-sk-v1:"));

    // Verify default `--network off` blocks outbound TCP connections using a native Rust probe.
    let helper = std::env::current_exe().unwrap();
    let net_check = ord
        .command([
            "agent",
            "--allow-env",
            "ORD_SANDBOX_NET_PROBE",
            "--",
            helper.to_str().unwrap(),
            "cli_agent_sandbox::sandbox_net_probe_child_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("ORD_SANDBOX_NET_PROBE", "1")
        .output()
        .unwrap();
    assert_eq!(
        net_check.status.code(),
        Some(42),
        "expected outbound TCP connect to fail under --network off; stdout={} stderr={}",
        stdout(&net_check),
        stderr(&net_check),
    );
}

#[test]
#[ignore]
fn sandbox_net_probe_child_helper() {
    if std::env::var_os("ORD_SANDBOX_NET_PROBE").is_none() {
        return;
    }
    let addr = std::net::SocketAddr::from(([1, 1, 1, 1], 80));
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)) {
        Ok(_) => std::process::exit(0),
        Err(_) => std::process::exit(42),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_network_allowlist_blocks_direct_tcp_and_udp_and_routes_via_proxy() {
    use std::io::Write as _;
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let ord = init_repo("agent-sandbox-allowlist-netns");

    // Host TCP canary listener (NOT allowlisted).
    let canary_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let canary_tcp_port = canary_tcp.local_addr().unwrap().port();
    canary_tcp.set_nonblocking(true).unwrap();
    let canary_tcp_hit = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let canary_tcp_hit_bg = Arc::clone(&canary_tcp_hit);
    let stop_tcp = Arc::clone(&stop);
    let tcp_thread = thread::spawn(move || {
        while !stop_tcp.load(Ordering::Relaxed) {
            match canary_tcp.accept() {
                Ok(_) => {
                    canary_tcp_hit_bg.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Host UDP canary listener (NOT allowlisted).
    let canary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let canary_udp_port = canary_udp.local_addr().unwrap().port();
    canary_udp.set_nonblocking(true).unwrap();
    let canary_udp_hit = Arc::new(AtomicBool::new(false));
    let canary_udp_hit_bg = Arc::clone(&canary_udp_hit);
    let stop_udp = Arc::clone(&stop);
    let udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !stop_udp.load(Ordering::Relaxed) {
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

    // Allowlisted host TCP listener.
    let allowed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed_tcp.local_addr().unwrap().port();
    allowed_tcp.set_nonblocking(true).unwrap();
    let stop_allowed = Arc::clone(&stop);
    let allowed_thread = thread::spawn(move || {
        while !stop_allowed.load(Ordering::Relaxed) {
            match allowed_tcp.accept() {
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

    let helper = std::env::current_exe().unwrap();
    let allow_host = format!("127.0.0.1:{allowed_port}");
    let out = ord
        .command([
            "agent",
            "--network",
            "allowlist",
            "--allow-host",
            &allow_host,
            "--allow-env",
            "ORD_TEST_ALLOWLIST_PROBE",
            "--allow-env",
            "ORD_TEST_CANARY_TCP_PORT",
            "--allow-env",
            "ORD_TEST_CANARY_UDP_PORT",
            "--allow-env",
            "ORD_TEST_ALLOWED_PORT",
            "--",
            helper.to_str().unwrap(),
            "cli_agent_sandbox::sandbox_allowlist_probe_child_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("ORD_TEST_ALLOWLIST_PROBE", "1")
        .env("ORD_TEST_CANARY_TCP_PORT", canary_tcp_port.to_string())
        .env("ORD_TEST_CANARY_UDP_PORT", canary_udp_port.to_string())
        .env("ORD_TEST_ALLOWED_PORT", allowed_port.to_string())
        .output()
        .unwrap();

    // Give UDP listener a brief window to observe any leaked datagrams before stopping.
    thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::Relaxed);
    let _ = tcp_thread.join();
    let _ = udp_thread.join();
    let _ = allowed_thread.join();

    assert!(
        !canary_tcp_hit.load(Ordering::SeqCst),
        "direct TCP connection bypassed Linux --network allowlist netns"
    );
    assert!(
        !canary_udp_hit.load(Ordering::SeqCst),
        "direct UDP datagram bypassed Linux --network allowlist netns"
    );
    assert!(
        out.status.success(),
        "allowlist netns child probe failed (exit={:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        stdout(&out),
        stderr(&out),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn sandbox_allowlist_probe_child_helper() {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    use std::time::Duration;

    if std::env::var_os("ORD_TEST_ALLOWLIST_PROBE").is_none() {
        return;
    }
    let canary_tcp_port: u16 = std::env::var("ORD_TEST_CANARY_TCP_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let canary_udp_port: u16 = std::env::var("ORD_TEST_CANARY_UDP_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let allowed_port: u16 = std::env::var("ORD_TEST_ALLOWED_PORT")
        .unwrap()
        .parse()
        .unwrap();

    // 1. Direct TCP to non-allowlisted host canary must fail in isolated netns.
    let canary_addr = SocketAddr::from(([127, 0, 0, 1], canary_tcp_port));
    if TcpStream::connect_timeout(&canary_addr, Duration::from_secs(1)).is_ok() {
        std::process::exit(10);
    }

    // 2. Direct TCP even to the allowlisted host port must fail (must route via proxy).
    let allowed_addr = SocketAddr::from(([127, 0, 0, 1], allowed_port));
    if TcpStream::connect_timeout(&allowed_addr, Duration::from_secs(1)).is_ok() {
        std::process::exit(11);
    }

    // 3. Direct UDP to host loopback canary and external DNS must be blocked by netns.
    if let Ok(udp) = UdpSocket::bind("0.0.0.0:0") {
        let _ = udp.send_to(b"ORD_UDP_BYPASS_CANARY", ("127.0.0.1", canary_udp_port));
        let external_dns = SocketAddr::from(([1, 1, 1, 1], 53));
        if udp.send_to(b"ORD_DNS_PROBE", external_dns).is_ok() {
            std::process::exit(12);
        }
    }

    // 4. HTTP_PROXY and HTTPS_PROXY must point to the isolated loopback proxy forwarder.
    let http_proxy = std::env::var("HTTP_PROXY").unwrap_or_default();
    let https_proxy = std::env::var("HTTPS_PROXY").unwrap_or_default();
    let Some(proxy_host_port) = http_proxy.strip_prefix("http://") else {
        std::process::exit(13);
    };
    if https_proxy != http_proxy || !proxy_host_port.starts_with("127.0.0.1:") {
        std::process::exit(13);
    }

    // 5. Proxy CONNECT to non-allowlisted canary must return 403 Forbidden.
    let Ok(mut denied) = TcpStream::connect(proxy_host_port) else {
        std::process::exit(14);
    };
    let _ = denied.set_read_timeout(Some(Duration::from_secs(5)));
    let deny_req = format!(
        "CONNECT 127.0.0.1:{canary_tcp_port} HTTP/1.1\r\nHost: 127.0.0.1:{canary_tcp_port}\r\n\r\n"
    );
    if denied.write_all(deny_req.as_bytes()).is_err() {
        std::process::exit(14);
    }
    let mut deny_resp = [0u8; 128];
    let n = denied.read(&mut deny_resp).unwrap_or(0);
    if !deny_resp
        .get(..n)
        .is_some_and(|b| b.starts_with(b"HTTP/1.1 403 Forbidden"))
    {
        std::process::exit(14);
    }

    // 6. Proxy CONNECT to allowlisted target must succeed and tunnel payload.
    let Ok(mut allowed) = TcpStream::connect(proxy_host_port) else {
        std::process::exit(15);
    };
    let _ = allowed.set_read_timeout(Some(Duration::from_secs(5)));
    let allow_req = format!(
        "CONNECT 127.0.0.1:{allowed_port} HTTP/1.1\r\nHost: 127.0.0.1:{allowed_port}\r\n\r\n"
    );
    if allowed.write_all(allow_req.as_bytes()).is_err() {
        std::process::exit(15);
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 128];
    while buf.len() < 256 {
        match allowed.read(&mut chunk) {
            Ok(0) => break,
            Ok(r) => {
                if let Some(slice) = chunk.get(..r) {
                    buf.extend_from_slice(slice);
                }
                if buf
                    .windows(b"ORD_ALLOWED_OK".len())
                    .any(|w| w == b"ORD_ALLOWED_OK")
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if !buf.starts_with(b"HTTP/1.1 200 Connection Established")
        || !buf
            .windows(b"ORD_ALLOWED_OK".len())
            .any(|w| w == b"ORD_ALLOWED_OK")
    {
        std::process::exit(15);
    }
}

#[test]
fn sandbox_fails_closed_when_unavailable_and_supports_sandbox_off_opt_out() {
    let ord = init_repo("agent-sandbox-fail-closed");

    // Forced sandbox unavailability must fail closed BEFORE creating a run or
    // spawning the child, and print remediation mentioning `--sandbox off`.
    let fail_text = ord
        .command(["agent", "--", "true"])
        .env("ORD_TEST_FORCE_SANDBOX_UNAVAILABLE", "1")
        .output()
        .unwrap();
    assert!(
        !fail_text.status.success(),
        "expected fail-closed non-zero exit"
    );
    let err_text = stderr(&fail_text);
    assert!(
        err_text.contains("sandbox") && err_text.contains("--sandbox off"),
        "expected fail-closed sandbox diagnostic mentioning --sandbox off, got: {err_text}"
    );

    // No run should have been recorded on fail-closed refusal.
    let list_after_fail = ord.run_in_process(["agent", "list", "--json"]);
    assert!(list_after_fail.status.success());
    assert!(
        stdout(&list_after_fail).contains("\"runs\":[]"),
        "fail-closed refusal must not create a run: {}",
        stdout(&list_after_fail)
    );

    // Explicit `--sandbox off` runs unconfined even when host sandboxing is unavailable.
    #[cfg(unix)]
    {
        let off = ord
            .command([
                "agent",
                "--sandbox",
                "off",
                "--",
                "sh",
                "-c",
                "printf '%s' \"$AWS_SECRET_ACCESS_KEY\"",
            ])
            .env("ORD_TEST_FORCE_SANDBOX_UNAVAILABLE", "1")
            .env("AWS_SECRET_ACCESS_KEY", "unconfined-ok")
            .output()
            .unwrap();
        assert!(off.status.success(), "{}", stderr(&off));
        assert_eq!(stdout(&off), "unconfined-ok");
    }
    #[cfg(windows)]
    {
        let off = ord
            .command([
                "agent",
                "--sandbox",
                "off",
                "--",
                "cmd",
                "/C",
                "echo %AWS_SECRET_ACCESS_KEY%",
            ])
            .env("ORD_TEST_FORCE_SANDBOX_UNAVAILABLE", "1")
            .env("AWS_SECRET_ACCESS_KEY", "unconfined-ok")
            .output()
            .unwrap();
        assert!(off.status.success(), "{}", stderr(&off));
        assert_eq!(stdout(&off).trim(), "unconfined-ok");
    }
}

#[test]
fn sandbox_policy_show_and_list_report_mode_backend_network_and_sources() {
    let ord = init_repo("agent-sandbox-policy-report");

    // Configure local preferences and a named profile.
    for (k, v) in [
        ("agent.sandbox", "strict"),
        ("agent.network", "allowlist"),
        ("agent.network_allowlist", "api.github.com:443,crates.io"),
        ("agent.allow_env", "RUST_LOG,CARGO_TERM_COLOR"),
        ("agent.profile.ci.sandbox", "workspace"),
        ("agent.profile.ci.network", "off"),
    ] {
        let set = ord.run_in_process(["config", "set", "--local", k, v]);
        assert!(
            set.status.success(),
            "config set {k}={v} failed: {}",
            stderr(&set)
        );
    }

    let policy_text = ord.run_in_process(["agent", "policy"]);
    assert!(policy_text.status.success(), "{}", stderr(&policy_text));
    let pt = stdout(&policy_text);
    assert!(pt.contains("sandbox:"), "{pt}");
    assert!(pt.contains("strict"), "{pt}");
    assert!(pt.contains("sandbox_backend:"), "{pt}");
    assert!(pt.contains("network:"), "{pt}");
    assert!(pt.contains("allowlist"), "{pt}");
    assert!(pt.contains("api.github.com:443"), "{pt}");
    assert!(pt.contains("RUST_LOG"), "{pt}");

    let policy_json = ord.run_in_process(["agent", "policy", "--profile", "ci", "--json"]);
    assert!(policy_json.status.success(), "{}", stderr(&policy_json));
    let pj = stdout(&policy_json);
    assert!(pj.contains("\"sandbox\":\"workspace\""), "{pj}");
    assert!(
        pj.contains("\"sandbox_source\":\"profile:ci (local)\""),
        "{pj}"
    );
    assert!(pj.contains("\"sandbox_backend\":\""), "{pj}");
    assert!(pj.contains("\"network\":\"off\""), "{pj}");
    assert!(
        pj.contains("\"network_source\":\"profile:ci (local)\""),
        "{pj}"
    );
    assert!(
        pj.contains("\"allow_env\":[\"RUST_LOG\",\"CARGO_TERM_COLOR\"]"),
        "{pj}"
    );
    assert!(pj.contains("\"allow_env_source\":\"local\""), "{pj}");

    // Run one sandboxed run and one `--sandbox off` run and inspect `show` + `list`.
    #[cfg(any(unix, windows))]
    {
        #[cfg(unix)]
        let noop_cmd: &[&str] = &["true"];
        #[cfg(windows)]
        let noop_cmd: &[&str] = &["cmd", "/C", "exit", "0"];

        let mut r1_args = vec!["agent", "--profile", "ci", "-m", "sandboxed ci run", "--"];
        r1_args.extend_from_slice(noop_cmd);
        let r1 = ord.run(&r1_args);
        assert!(r1.status.success(), "{}", stderr(&r1));

        let mut r2_args = vec![
            "agent",
            "--sandbox",
            "off",
            "--network",
            "host",
            "-m",
            "unconfined run",
            "--",
        ];
        r2_args.extend_from_slice(noop_cmd);
        let r2 = ord.run(&r2_args);
        assert!(r2.status.success(), "{}", stderr(&r2));

        let list_text = ord.run_in_process(["agent", "list"]);
        assert!(list_text.status.success(), "{}", stderr(&list_text));
        let lt = stdout(&list_text);
        assert!(lt.contains("[sandbox:workspace]"), "{lt}");
        assert!(lt.contains("[sandbox:off]"), "{lt}");

        let list_json = ord.run_in_process(["agent", "list", "--json"]);
        assert!(list_json.status.success(), "{}", stderr(&list_json));
        let lj = stdout(&list_json);
        assert!(lj.contains("\"sandbox\":\"workspace\""), "{lj}");
        assert!(lj.contains("\"sandbox\":\"off\""), "{lj}");
        assert!(lj.contains("\"sandbox_backend\":\"none\""), "{lj}");
        #[cfg(windows)]
        assert!(
            lj.contains("\"sandbox_backend\":\"windows-appcontainer\""),
            "{lj}"
        );
        assert!(lj.contains("\"network\":\"off\""), "{lj}");
        assert!(lj.contains("\"network\":\"host\""), "{lj}");

        // Extract newest run ID prefix from `agent list` (line 1 is header, line 2 is newest).
        let newest_prefix = lt
            .lines()
            .nth(1)
            .and_then(|line| line.split_whitespace().next())
            .expect("expected run row in agent list");
        let show_text = ord.run_in_process(["agent", "show", newest_prefix]);
        assert!(show_text.status.success(), "{}", stderr(&show_text));
        let st = stdout(&show_text);
        assert!(st.contains("sandbox:"), "{st}");
        assert!(st.contains("network:"), "{st}");

        let show_json = ord.run_in_process(["agent", "show", newest_prefix, "--json"]);
        assert!(show_json.status.success(), "{}", stderr(&show_json));
        let sj = stdout(&show_json);
        assert!(sj.contains("\"sandbox\":\"off\""), "{sj}");
        assert!(sj.contains("\"sandbox_backend\":\"none\""), "{sj}");
        assert!(sj.contains("\"network\":\"host\""), "{sj}");
    }
}

fn tree_contains(path: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return false;
        };
        if meta.is_dir() {
            tree_contains(&p, needle)
        } else if meta.is_file() {
            fs::read(&p)
                .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                .unwrap_or(false)
        } else {
            false
        }
    })
}
