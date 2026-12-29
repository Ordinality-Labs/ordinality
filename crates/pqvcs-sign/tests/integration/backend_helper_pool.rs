//! End-to-end integration tests for pooled persistent stdio `sign-stream`
//! external helper workers in `pqvcs-sign`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::num::NonZeroUsize;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use pqvcs_kernel::crypto::{KeyPair, Profile};

use crate::common::Tool;

/// Must stay aligned with `MAX_HELPER_WORKERS` in `pqvcs-keystore`.
const MAX_HELPER_WORKERS: usize = 8;

fn expected_worker_budget() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_HELPER_WORKERS)
}

/// Local TCP signing oracle backed by a real `KeyPair` so helper scripts
/// produce real ML-DSA / composite signatures verified by `pqvcs-sign`.
struct SignOracle {
    pair: Arc<KeyPair>,
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SignOracle {
    fn start() -> Self {
        let pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let pair_bg = Arc::clone(&pair);

        let handle = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let p = Arc::clone(&pair_bg);
                        conns.push(thread::spawn(move || {
                            let mut writer = stream.try_clone().unwrap();
                            let mut reader = BufReader::new(stream);
                            let mut line = String::new();
                            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                                let msg = hex::decode(line.trim()).unwrap();
                                let sig = p.sign(&msg).unwrap();
                                let resp = format!("{}\n", hex::encode(sig.bytes()));
                                if writer.write_all(resp.as_bytes()).is_err()
                                    || writer.flush().is_err()
                                {
                                    break;
                                }
                                line.clear();
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for h in conns {
                let _ = h.join();
            }
        });

        Self {
            pair,
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn key_id_hex(&self) -> String {
        hex::encode(self.pair.key_id().as_bytes())
    }

    fn alg_id(&self) -> String {
        std::str::from_utf8(self.pair.alg().id())
            .unwrap()
            .to_owned()
    }

    fn public_hex(&self) -> String {
        hex::encode(self.pair.public().encode())
    }
}

impl Drop for SignOracle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn read_log(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn count_prefix(lines: &[String], prefix: &str) -> usize {
    lines.iter().filter(|l| l.starts_with(prefix)).count()
}

fn make_streaming_helper(oracle: &SignOracle, log_path: &Path, extra_stream_code: &str) -> String {
    format!(
        r#"#!/usr/bin/env python3
import os, socket, sys

LOG = {log:?}
ADDR = {addr:?}
ALG = {alg:?}
PUB = {pub:?}

def log(entry):
    with open(LOG, "a") as f:
        f.write(f"{{entry}}:{{os.getpid()}}\n")

cmd = sys.argv[1] if len(sys.argv) > 1 else ""
log(cmd)

if cmd == "public-key":
    sys.stdout.write(f"{{ALG}}\n{{PUB}}\n")
    sys.stdout.flush()
    sys.exit(0)

host, port = ADDR.rsplit(":", 1)
port = int(port)

if cmd == "sign":
    data = sys.stdin.buffer.read()
    with socket.create_connection((host, port)) as sock:
        sock.sendall((data.hex() + "\n").encode("ascii"))
        resp = sock.makefile("r").readline()
    sys.stdout.write(resp)
    sys.stdout.flush()
    sys.exit(0)

if cmd == "sign-stream":
    sock = socket.create_connection((host, port))
    sock_r = sock.makefile("r")
    count = 0
    for line in sys.stdin:
        count += 1
{extra}
        sock.sendall(line.encode("ascii"))
        resp = sock_r.readline()
        sys.stdout.write(resp)
        sys.stdout.flush()
    log("eof")
    sock.close()
    sys.exit(0)

sys.stderr.write(f"unknown subcommand: {{cmd}}\n")
sys.exit(2)
"#,
        log = log_path.to_str().unwrap(),
        addr = oracle.addr,
        alg = oracle.alg_id(),
        pub = oracle.public_hex(),
        extra = extra_stream_code,
    )
}

#[test]
fn batch_32_files_with_streaming_helper_bounds_spawns_and_verifies() {
    let tool = Tool::new("helper-pool-batch-32");
    let oracle = SignOracle::start();
    let log_path = tool.dir().join("helper-spawns.log");
    let helper = write_script(
        tool.dir(),
        "pkcs11-stream-helper.py",
        &make_streaming_helper(&oracle, &log_path, ""),
    );

    let mut artifacts = Vec::with_capacity(32);
    for i in 0..32usize {
        let path = tool.dir().join(format!("artifact-{i:02}.bin"));
        fs::write(&path, format!("release payload #{i}")).unwrap();
        artifacts.push(path);
    }

    let mut args = vec![
        "sign".to_owned(),
        "--signer-backend".to_owned(),
        "pkcs11".to_owned(),
        "--key-uri".to_owned(),
        "pkcs11:token=yubihsm;object=release-key".to_owned(),
    ];
    for a in &artifacts {
        args.push(a.to_str().unwrap().to_owned());
    }

    let out = tool
        .command(&args)
        .env("PQVCS_PKCS11_HELPER", &helper)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pqvcs-sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lines = read_log(&log_path);
    let pk_spawns = count_prefix(&lines, "public-key:");
    let stream_spawns = count_prefix(&lines, "sign-stream:");
    let oneshot_spawns = count_prefix(&lines, "sign:");
    let eof_count = count_prefix(&lines, "eof:");
    let budget = expected_worker_budget();

    assert_eq!(pk_spawns, 1, "expected 1 public-key spawn: {lines:?}");
    assert!(
        (1..=budget).contains(&stream_spawns),
        "expected 1..={budget} sign-stream spawns, got {stream_spawns}: {lines:?}"
    );
    assert_eq!(
        oneshot_spawns, 0,
        "expected 0 one-shot sign spawns: {lines:?}"
    );
    assert_eq!(
        eof_count, stream_spawns,
        "every stream worker must exit cleanly on stdin EOF: {lines:?}"
    );

    // Verify all 32 produced .pqsig files with `pqvcs-sign verify`.
    let key_id = oracle.key_id_hex();
    let mut verify_args = vec!["verify".to_owned(), "--key".to_owned(), key_id];
    for a in &artifacts {
        verify_args.push(a.to_str().unwrap().to_owned());
    }
    let verify_out = tool.run(&verify_args);
    assert!(
        verify_out.status.success(),
        "pqvcs-sign verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn batch_with_legacy_one_shot_helper_falls_back_and_verifies() {
    let tool = Tool::new("helper-pool-legacy-batch");
    let oracle = SignOracle::start();
    let log_path = tool.dir().join("legacy-spawns.log");
    let script = format!(
        r#"#!/usr/bin/env python3
import os, socket, sys

LOG = {log:?}
ADDR = {addr:?}
ALG = {alg:?}
PUB = {pub:?}

with open(LOG, "a") as f:
    f.write(f"{{sys.argv[1]}}:{{os.getpid()}}\n")

cmd = sys.argv[1]
if cmd == "public-key":
    sys.stdout.write(f"{{ALG}}\n{{PUB}}\n")
    sys.stdout.flush()
    sys.exit(0)
if cmd == "sign":
    data = sys.stdin.buffer.read()
    host, port = ADDR.rsplit(":", 1)
    with socket.create_connection((host, int(port))) as sock:
        sock.sendall((data.hex() + "\n").encode("ascii"))
        resp = sock.makefile("r").readline()
    sys.stdout.write(resp)
    sys.stdout.flush()
    sys.exit(0)

sys.stderr.write("sign-stream unsupported\n")
sys.exit(2)
"#,
        log = log_path.to_str().unwrap(),
        addr = oracle.addr,
        alg = oracle.alg_id(),
        pub = oracle.public_hex(),
    );
    let helper = write_script(tool.dir(), "legacy-helper.py", &script);

    let mut artifacts = Vec::new();
    let artifact_count = MAX_HELPER_WORKERS + 4;
    for i in 0..artifact_count {
        let path = tool.dir().join(format!("legacy-{i}.bin"));
        fs::write(&path, format!("legacy payload {i}")).unwrap();
        artifacts.push(path);
    }

    let mut args = vec![
        "sign".to_owned(),
        "--signer-backend".to_owned(),
        "pkcs11".to_owned(),
        "--key-uri".to_owned(),
        "pkcs11:token=yubihsm;object=legacy-key".to_owned(),
    ];
    for a in &artifacts {
        args.push(a.to_str().unwrap().to_owned());
    }

    let out = tool
        .command(&args)
        .env("PQVCS_PKCS11_HELPER", &helper)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "legacy sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lines = read_log(&log_path);
    let stream_spawns = count_prefix(&lines, "sign-stream:");
    let budget = expected_worker_budget();
    assert_eq!(count_prefix(&lines, "public-key:"), 1);
    assert!(
        (1..=budget).contains(&stream_spawns),
        "expected 1..={budget} failed sign-stream probes, got {stream_spawns}: {lines:?}"
    );
    assert_eq!(count_prefix(&lines, "sign:"), artifact_count);

    let key_id = oracle.key_id_hex();
    let mut verify_args = vec!["verify".to_owned(), "--key".to_owned(), key_id];
    for a in &artifacts {
        verify_args.push(a.to_str().unwrap().to_owned());
    }
    let verify_out = tool.run(&verify_args);
    assert!(
        verify_out.status.success(),
        "legacy verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn key_inspection_spawns_only_public_key_and_zero_workers() {
    let tool = Tool::new("helper-pool-key-only");
    let oracle = SignOracle::start();
    let log_path = tool.dir().join("key-only.log");
    let helper = write_script(
        tool.dir(),
        "helper.py",
        &make_streaming_helper(&oracle, &log_path, ""),
    );

    let out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "pkcs11",
            "--key-uri",
            "pkcs11:token=yubihsm;object=inspect-key",
        ])
        .env("PQVCS_PKCS11_HELPER", &helper)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pqvcs-sign key failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lines = read_log(&log_path);
    assert_eq!(count_prefix(&lines, "public-key:"), 1);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 0);
    assert_eq!(count_prefix(&lines, "sign:"), 0);
}

#[test]
fn batch_32_files_recovers_from_mid_batch_worker_crash() {
    let tool = Tool::new("helper-pool-crash-32");
    let oracle = SignOracle::start();
    let log_path = tool.dir().join("crash-spawns.log");
    // Crash on the 4th message in any worker process.
    let crash_code = "        if count == 4:\n            sys.exit(1)\n";
    let helper = write_script(
        tool.dir(),
        "crashing-helper.py",
        &make_streaming_helper(&oracle, &log_path, crash_code),
    );

    let mut artifacts = Vec::with_capacity(32);
    for i in 0..32usize {
        let path = tool.dir().join(format!("crash-artifact-{i:02}.bin"));
        fs::write(&path, format!("crash recovery payload #{i}")).unwrap();
        artifacts.push(path);
    }

    let mut args = vec![
        "sign".to_owned(),
        "--signer-backend".to_owned(),
        "pkcs11".to_owned(),
        "--key-uri".to_owned(),
        "pkcs11:token=yubihsm;object=crash-key".to_owned(),
    ];
    for a in &artifacts {
        args.push(a.to_str().unwrap().to_owned());
    }

    let out = tool
        .command(&args)
        .env("PQVCS_PKCS11_HELPER", &helper)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "crash-recovery sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lines = read_log(&log_path);
    assert_eq!(count_prefix(&lines, "public-key:"), 1);
    assert_eq!(count_prefix(&lines, "sign:"), 0);
    assert!(
        count_prefix(&lines, "sign-stream:") >= 2,
        "expected replacement workers after mid-batch crash: {lines:?}"
    );

    let key_id = oracle.key_id_hex();
    let mut verify_args = vec!["verify".to_owned(), "--key".to_owned(), key_id];
    for a in &artifacts {
        verify_args.push(a.to_str().unwrap().to_owned());
    }
    let verify_out = tool.run(&verify_args);
    assert!(
        verify_out.status.success(),
        "crash-recovery verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}
