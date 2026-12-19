//! Exercises the service as a separate operating-system process.

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, OperatorClient, OperatorTransport,
    PeerCredential,
};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_secret_file() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "pqvcs-hosted-service-test-{}-{nanos}.secret",
        std::process::id()
    ));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(b"test-peer-secret-32-bytes-long!!!!")
        .unwrap();
    path
}

fn free_loopback_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn service_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-hosted-service")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-hosted-service"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-hosted-service")))
}

fn scope() -> HostedScope {
    HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap()
}

#[test]
fn operator_exchange_uses_the_real_service_process() {
    let secret_path = temp_secret_file();
    let port = free_loopback_port();
    let child = Command::new(service_binary())
        .args([
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--identity",
            "service",
            "--peer",
            "operator",
            "operator",
            secret_path.to_str().unwrap(),
            "--echo",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child = ChildGuard(child);

    let endpoint = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while std::net::TcpStream::connect(endpoint).is_err() {
        assert!(Instant::now() < deadline, "service process did not listen");
        std::thread::sleep(Duration::from_millis(10));
    }

    let operator = OperatorClient::new(
        endpoint,
        PeerCredential::operator("operator", b"test-peer-secret-32-bytes-long!!!!".to_vec()),
    )
    .unwrap();
    let response = operator
        .exchange_operator(
            HostedRequest {
                scope: scope(),
                operation: "status".into(),
                request_id: b"operator-process".to_vec(),
                expected_revision: 0,
                payload: b"process-echo".to_vec(),
            },
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
    assert_eq!(response.result, b"process-echo");

    drop(child);
    let _ = std::fs::remove_file(secret_path);
}
