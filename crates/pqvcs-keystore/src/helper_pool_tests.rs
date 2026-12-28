//! Unit tests for persistent stdio `sign-stream` helper worker pooling.

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::{verify_signature, KeyPair, Profile};
use pqvcs_kernel::{KernelError, SigError};

use crate::helper_pool::HelperPool;
use crate::signer::{CloudKmsSigner, OsKeychainSigner, Pkcs11Signer, SignerBackend};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("pqvcs-helper-pool-{label}-{pid}-{seq}-{nanos}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = (hi_b as char).to_digit(16).unwrap() as u8;
        let lo = (lo_b as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

/// Local TCP signing oracle backed by a real `KeyPair` so Python helper scripts
/// produce cryptographically valid ML-DSA / composite signatures.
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
                                let msg = decode_hex(line.trim());
                                let sig = p.sign(&msg).unwrap();
                                let resp = format!("{}\n", encode_hex(sig.bytes()));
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

    fn alg_id(&self) -> String {
        std::str::from_utf8(self.pair.alg().id())
            .unwrap()
            .to_owned()
    }

    fn public_hex(&self) -> String {
        encode_hex(&self.pair.public().encode())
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

fn write_helper_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn read_log_lines(log_path: &Path) -> Vec<String> {
    fs::read_to_string(log_path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn count_prefix(lines: &[String], prefix: &str) -> usize {
    lines.iter().filter(|l| l.starts_with(prefix)).count()
}

fn streaming_helper_script(
    oracle: &SignOracle,
    log_path: &Path,
    extra_stream_logic: &str,
) -> String {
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
        extra = extra_stream_logic,
    )
}

#[test]
fn sequential_32_messages_use_single_stream_worker() {
    let tmp = TempDir::new("seq32");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let helper = write_helper_script(
        tmp.path(),
        "helper.py",
        &streaming_helper_script(&oracle, &log_path, ""),
    );

    let signer = Pkcs11Signer::open(Some("tok"), "obj", "pkcs11:token=tok;object=obj", |var| {
        if var == "PQVCS_PKCS11_HELPER" {
            Some(OsString::from(&helper))
        } else {
            None
        }
    })
    .unwrap();

    // open_helper must spawn ONLY public-key (zero sign-stream workers).
    let after_open = read_log_lines(&log_path);
    assert_eq!(count_prefix(&after_open, "public-key:"), 1);
    assert_eq!(count_prefix(&after_open, "sign-stream:"), 0);
    assert_eq!(count_prefix(&after_open, "sign:"), 0);

    for i in 0..32u32 {
        let msg = format!("sequential-message-{i}");
        let sig = signer.sign(msg.as_bytes()).unwrap();
        verify_signature(signer.public_key(), msg.as_bytes(), &sig).unwrap();
    }

    let after_sign = read_log_lines(&log_path);
    assert_eq!(count_prefix(&after_sign, "public-key:"), 1);
    assert_eq!(count_prefix(&after_sign, "sign-stream:"), 1);
    assert_eq!(count_prefix(&after_sign, "sign:"), 0);

    // Also verify OsKeychainSigner and CloudKmsSigner route through the pool.
    let kc = OsKeychainSigner::open("svc", "acct", "keychain://svc/acct", |var| {
        if var == "PQVCS_KEYCHAIN_HELPER" {
            Some(OsString::from(&helper))
        } else {
            None
        }
    })
    .unwrap();
    let sig_kc = kc.sign(b"keychain-msg").unwrap();
    verify_signature(kc.public_key(), b"keychain-msg", &sig_kc).unwrap();

    let kms = CloudKmsSigner::open("aws", "k1", "kms://aws/k1", |var| {
        if var == "PQVCS_KMS_HELPER" {
            Some(OsString::from(&helper))
        } else {
            None
        }
    })
    .unwrap();
    let sig_kms = kms.sign(b"kms-msg").unwrap();
    verify_signature(kms.public_key(), b"kms-msg", &sig_kms).unwrap();
}

#[test]
fn parallel_32_messages_respect_worker_budget() {
    let tmp = TempDir::new("par32");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let helper = write_helper_script(
        tmp.path(),
        "helper.py",
        &streaming_helper_script(
            &oracle,
            &log_path,
            "        import time; time.sleep(0.002)\n",
        ),
    );

    let pool = Arc::new(HelperPool::with_budget(
        helper,
        "pkcs11:token=tok;object=obj".to_owned(),
        2,
    ));
    let alg = oracle.pair.alg();
    let public = oracle.pair.public().clone();

    let handles: Vec<_> = (0..8usize)
        .map(|tid| {
            let pool = Arc::clone(&pool);
            let public = public.clone();
            thread::spawn(move || {
                for i in 0..4usize {
                    let msg = format!("thread-{tid}-msg-{i}");
                    let sig = pool.sign(msg.as_bytes(), alg).unwrap();
                    verify_signature(&public, msg.as_bytes(), &sig).unwrap();
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
    drop(pool);

    let lines = read_log_lines(&log_path);
    let stream_spawns = count_prefix(&lines, "sign-stream:");
    assert!(
        (1..=2).contains(&stream_spawns),
        "expected 1..=2 sign-stream workers, got {stream_spawns}: {lines:?}"
    );
    assert_eq!(count_prefix(&lines, "sign:"), 0);
}

#[test]
fn legacy_helper_falls_back_to_one_shot_and_caches_mode() {
    let tmp = TempDir::new("legacy");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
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

sys.stderr.write("unsupported subcommand\n")
sys.exit(2)
"#,
        log = log_path.to_str().unwrap(),
        addr = oracle.addr,
        alg = oracle.alg_id(),
        pub = oracle.public_hex(),
    );
    let helper = write_helper_script(tmp.path(), "legacy.py", &script);

    let signer = Pkcs11Signer::open(Some("tok"), "obj", "pkcs11:token=tok;object=obj", |var| {
        if var == "PQVCS_PKCS11_HELPER" {
            Some(OsString::from(&helper))
        } else {
            None
        }
    })
    .unwrap();

    for i in 0..8u32 {
        let msg = format!("legacy-msg-{i}");
        let sig = signer.sign(msg.as_bytes()).unwrap();
        verify_signature(signer.public_key(), msg.as_bytes(), &sig).unwrap();
    }

    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "public-key:"), 1);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 1);
    assert_eq!(count_prefix(&lines, "sign:"), 8);
}

#[test]
fn legacy_helper_printing_usage_to_stdout_falls_back_cleanly() {
    let tmp = TempDir::new("legacy-stdout");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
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

sys.stdout.write("usage: helper <public-key|sign> --uri <uri>\n")
sys.stdout.flush()
sys.exit(1)
"#,
        log = log_path.to_str().unwrap(),
        addr = oracle.addr,
        alg = oracle.alg_id(),
        pub = oracle.public_hex(),
    );
    let helper = write_helper_script(tmp.path(), "legacy-stdout.py", &script);

    let signer = Pkcs11Signer::open(Some("tok"), "obj", "pkcs11:token=tok;object=obj", |var| {
        if var == "PQVCS_PKCS11_HELPER" {
            Some(OsString::from(&helper))
        } else {
            None
        }
    })
    .unwrap();

    for i in 0..4u32 {
        let msg = format!("legacy-stdout-msg-{i}");
        let sig = signer.sign(msg.as_bytes()).unwrap();
        verify_signature(signer.public_key(), msg.as_bytes(), &sig).unwrap();
    }

    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 1);
    assert_eq!(count_prefix(&lines, "sign:"), 4);
}

#[test]
fn mid_batch_worker_crash_reaps_and_replaces_without_deadlock() {
    let tmp = TempDir::new("crash");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    // Crash on the 3rd message handled by any single worker process.
    let crash_logic = "        if count == 3:\n            sys.exit(1)\n";
    let helper = write_helper_script(
        tmp.path(),
        "crash-helper.py",
        &streaming_helper_script(&oracle, &log_path, crash_logic),
    );

    let pool = Arc::new(HelperPool::with_budget(
        helper,
        "pkcs11:token=tok;object=obj".to_owned(),
        2,
    ));
    let alg = oracle.pair.alg();
    let public = oracle.pair.public().clone();

    let handles: Vec<_> = (0..4usize)
        .map(|tid| {
            let pool = Arc::clone(&pool);
            let public = public.clone();
            thread::spawn(move || {
                for i in 0..4usize {
                    let msg = format!("crash-test-{tid}-{i}");
                    let sig = pool.sign(msg.as_bytes(), alg).unwrap();
                    verify_signature(&public, msg.as_bytes(), &sig).unwrap();
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
    drop(pool);

    let lines = read_log_lines(&log_path);
    let stream_spawns = count_prefix(&lines, "sign-stream:");
    assert!(
        stream_spawns >= 3,
        "expected replacement workers to be spawned after crashes, got {stream_spawns}"
    );
}

#[test]
fn oversized_stdout_returns_malformed_and_discards_worker() {
    let tmp = TempDir::new("oversized");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    // On the 2nd message in a worker, emit > 64 KiB of hex.
    let bad_logic = "        if count == 2:\n            sys.stdout.write('a' * 70000 + '\\n')\n            sys.stdout.flush()\n            continue\n";
    let helper = write_helper_script(
        tmp.path(),
        "oversized.py",
        &streaming_helper_script(&oracle, &log_path, bad_logic),
    );

    let pool = HelperPool::with_budget(helper, "pkcs11:token=tok;object=obj".to_owned(), 1);
    let alg = oracle.pair.alg();
    let public = oracle.pair.public();

    // 1st call succeeds and warms the worker.
    let sig1 = pool.sign(b"msg-1", alg).unwrap();
    verify_signature(public, b"msg-1", &sig1).unwrap();

    // 2nd call triggers > 64 KiB response -> SigError::Malformed + worker discarded.
    let err = pool.sign(b"msg-2", alg).unwrap_err();
    assert!(
        matches!(err, KernelError::Signature(SigError::Malformed)),
        "expected SigError::Malformed, got {err:?}"
    );

    // 3rd call spawns a fresh worker (count resets to 1) and succeeds.
    let sig3 = pool.sign(b"msg-3", alg).unwrap();
    verify_signature(public, b"msg-3", &sig3).unwrap();

    drop(pool);
    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 2);
}

#[test]
fn invalid_hex_response_returns_malformed_and_discards_worker() {
    let tmp = TempDir::new("badhex");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let bad_logic = "        if count == 2:\n            sys.stdout.write('not-valid-hex!\\n')\n            sys.stdout.flush()\n            continue\n";
    let helper = write_helper_script(
        tmp.path(),
        "badhex.py",
        &streaming_helper_script(&oracle, &log_path, bad_logic),
    );

    let pool = HelperPool::with_budget(helper, "pkcs11:token=tok;object=obj".to_owned(), 1);
    let alg = oracle.pair.alg();
    let public = oracle.pair.public();

    let sig1 = pool.sign(b"msg-1", alg).unwrap();
    verify_signature(public, b"msg-1", &sig1).unwrap();

    let err = pool.sign(b"msg-2", alg).unwrap_err();
    assert!(
        matches!(err, KernelError::Signature(SigError::Malformed)),
        "expected SigError::Malformed, got {err:?}"
    );

    // Fresh worker spawned after faulty one was discarded.
    let sig3 = pool.sign(b"msg-3", alg).unwrap();
    verify_signature(public, b"msg-3", &sig3).unwrap();

    drop(pool);
    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 2);
}

#[test]
fn drop_closes_worker_stdin_and_leaves_zero_zombies() {
    let tmp = TempDir::new("drop-reap");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let helper = write_helper_script(
        tmp.path(),
        "helper.py",
        &streaming_helper_script(&oracle, &log_path, ""),
    );

    {
        let signer = Pkcs11Signer::open(Some("tok"), "obj", "pkcs11:token=tok;object=obj", |var| {
            if var == "PQVCS_PKCS11_HELPER" {
                Some(OsString::from(&helper))
            } else {
                None
            }
        })
        .unwrap();
        let sig = signer.sign(b"before-drop").unwrap();
        verify_signature(signer.public_key(), b"before-drop", &sig).unwrap();
    }

    let lines = read_log_lines(&log_path);
    let stream_pids: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("sign-stream:"))
        .collect();
    assert_eq!(stream_pids.len(), 1);

    let eof_pids: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("eof:"))
        .collect();
    assert_eq!(
        eof_pids, stream_pids,
        "every worker must observe stdin EOF on Drop: {lines:?}"
    );

    // Verify zero zombie/lingering child processes remain on Linux via /proc/<pid>/stat.
    #[cfg(target_os = "linux")]
    for pid in stream_pids {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(stat) = fs::read_to_string(&stat_path) {
            assert!(
                !stat.contains(") Z "),
                "worker pid {pid} remained as a zombie: {stat}"
            );
        }
    }
}

#[test]
fn cold_start_spawns_workers_concurrently_within_budget() {
    let tmp = TempDir::new("cold-barrier");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let barrier_dir = tmp.path().join("barrier");
    fs::create_dir_all(&barrier_dir).unwrap();

    let budget = 3usize;
    let barrier_logic = format!(
        r#"        if count == 1:
            import time
            bdir = {bdir:?}
            with open(os.path.join(bdir, str(os.getpid())), "w") as bf:
                bf.write("ready\n")
            deadline = time.monotonic() + 5.0
            while len(os.listdir(bdir)) < {budget}:
                if time.monotonic() > deadline:
                    sys.exit(1)
                time.sleep(0.005)
"#,
        bdir = barrier_dir.to_str().unwrap(),
        budget = budget,
    );
    let helper = write_helper_script(
        tmp.path(),
        "cold-barrier.py",
        &streaming_helper_script(&oracle, &log_path, &barrier_logic),
    );

    let pool = Arc::new(HelperPool::with_budget(
        helper,
        "pkcs11:token=tok;object=obj".to_owned(),
        budget,
    ));
    let alg = oracle.pair.alg();
    let public = oracle.pair.public().clone();
    let start = Arc::new(Barrier::new(6));

    let handles: Vec<_> = (0..6usize)
        .map(|tid| {
            let pool = Arc::clone(&pool);
            let public = public.clone();
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                for i in 0..2usize {
                    let msg = format!("cold-barrier-{tid}-{i}");
                    let sig = pool.sign(msg.as_bytes(), alg).unwrap();
                    verify_signature(&public, msg.as_bytes(), &sig).unwrap();
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
    drop(pool);

    let lines = read_log_lines(&log_path);
    assert_eq!(
        count_prefix(&lines, "sign-stream:"),
        budget,
        "expected exactly worker_budget={budget} concurrent cold workers: {lines:?}"
    );
    assert_eq!(count_prefix(&lines, "sign:"), 0);
    assert_eq!(count_prefix(&lines, "eof:"), budget);
}

#[test]
fn concurrent_legacy_helper_reaps_failed_probes_caches_one_shot() {
    let tmp = TempDir::new("concurrent-legacy");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let script = format!(
        r#"#!/usr/bin/env python3
import os, socket, sys

LOG = {log:?}
ADDR = {addr:?}

with open(LOG, "a") as f:
    f.write(f"{{sys.argv[1]}}:{{os.getpid()}}\n")

cmd = sys.argv[1]
if cmd == "sign":
    data = sys.stdin.buffer.read()
    host, port = ADDR.rsplit(":", 1)
    with socket.create_connection((host, int(port))) as sock:
        sock.sendall((data.hex() + "\n").encode("ascii"))
        resp = sock.makefile("r").readline()
    sys.stdout.write(resp)
    sys.stdout.flush()
    sys.exit(0)

sys.stderr.write("unsupported subcommand\n")
sys.exit(2)
"#,
        log = log_path.to_str().unwrap(),
        addr = oracle.addr,
    );
    let helper = write_helper_script(tmp.path(), "legacy-concurrent.py", &script);

    let budget = 3usize;
    let pool = Arc::new(HelperPool::with_budget(
        helper,
        "pkcs11:token=tok;object=obj".to_owned(),
        budget,
    ));
    let alg = oracle.pair.alg();
    let public = oracle.pair.public().clone();
    let start = Arc::new(Barrier::new(6));

    let handles: Vec<_> = (0..6usize)
        .map(|tid| {
            let pool = Arc::clone(&pool);
            let public = public.clone();
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                for i in 0..3usize {
                    let msg = format!("legacy-par-{tid}-{i}");
                    let sig = pool.sign(msg.as_bytes(), alg).unwrap();
                    verify_signature(&public, msg.as_bytes(), &sig).unwrap();
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let after_batch = read_log_lines(&log_path);
    let initial_probes = count_prefix(&after_batch, "sign-stream:");
    assert!(
        (1..=budget).contains(&initial_probes),
        "expected 1..={budget} failed sign-stream probes, got {initial_probes}: {after_batch:?}"
    );
    assert_eq!(count_prefix(&after_batch, "sign:"), 18);

    // Subsequent calls must skip sign-stream because OneShotOnly is cached.
    for i in 0..4usize {
        let msg = format!("legacy-after-{i}");
        let sig = pool.sign(msg.as_bytes(), alg).unwrap();
        verify_signature(&public, msg.as_bytes(), &sig).unwrap();
    }
    drop(pool);

    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "sign-stream:"), initial_probes);
    assert_eq!(count_prefix(&lines, "sign:"), 22);

    #[cfg(target_os = "linux")]
    for pid in lines.iter().filter_map(|l| l.strip_prefix("sign-stream:")) {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(stat) = fs::read_to_string(&stat_path) {
            assert!(
                !stat.contains(") Z "),
                "failed probe pid {pid} remained as a zombie: {stat}"
            );
        }
    }
}

#[test]
fn mixed_probe_failure_after_supported_keeps_supported_sticky() {
    let tmp = TempDir::new("mixed-probe");
    let oracle = SignOracle::start();
    let log_path = tmp.path().join("spawns.log");
    let started_dir = tmp.path().join("started");
    fs::create_dir_all(&started_dir).unwrap();
    let supported_flag = tmp.path().join("supported.flag");
    let fail_hex = encode_hex(b"fail-probe");

    let mixed_logic = format!(
        r#"        if count == 1:
            import time
            sdir = {sdir:?}
            with open(os.path.join(sdir, str(os.getpid())), "w") as sf:
                sf.write("started\n")
            deadline = time.monotonic() + 5.0
            while len(os.listdir(sdir)) < 2:
                if time.monotonic() > deadline:
                    sys.exit(1)
                time.sleep(0.005)
            if line.strip() == {fail_hex:?}:
                flag = {flag:?}
                while not os.path.exists(flag):
                    if time.monotonic() > deadline:
                        sys.exit(1)
                    time.sleep(0.005)
                sys.exit(1)
"#,
        sdir = started_dir.to_str().unwrap(),
        fail_hex = fail_hex,
        flag = supported_flag.to_str().unwrap(),
    );
    let helper = write_helper_script(
        tmp.path(),
        "mixed-probe.py",
        &streaming_helper_script(&oracle, &log_path, &mixed_logic),
    );

    let pool = Arc::new(HelperPool::with_budget(
        helper,
        "pkcs11:token=tok;object=obj".to_owned(),
        2,
    ));
    let alg = oracle.pair.alg();
    let public = oracle.pair.public().clone();
    let start = Arc::new(Barrier::new(2));

    let pool_good = Arc::clone(&pool);
    let public_good = public.clone();
    let start_good = Arc::clone(&start);
    let flag_path = supported_flag.clone();
    let good_handle = thread::spawn(move || {
        start_good.wait();
        let sig = pool_good.sign(b"good-probe", alg).unwrap();
        verify_signature(&public_good, b"good-probe", &sig).unwrap();
        // return_worker has already promoted StreamMode::Supported before sign() returns.
        fs::write(&flag_path, b"supported\n").unwrap();
    });

    let pool_fail = Arc::clone(&pool);
    let start_fail = Arc::clone(&start);
    let fail_handle = thread::spawn(move || {
        start_fail.wait();
        pool_fail.sign(b"fail-probe", alg)
    });

    good_handle.join().unwrap();
    let fail_res = fail_handle.join().unwrap();
    assert!(
        matches!(fail_res, Err(KernelError::InvalidParams(_))),
        "expected stream worker error without one-shot fallback, got {fail_res:?}"
    );

    // StreamMode::Supported must remain sticky and reuse the healthy stream worker.
    let sig_after = pool.sign(b"after-mixed", alg).unwrap();
    verify_signature(&public, b"after-mixed", &sig_after).unwrap();
    drop(pool);

    let lines = read_log_lines(&log_path);
    assert_eq!(count_prefix(&lines, "sign:"), 0);
    assert_eq!(count_prefix(&lines, "sign-stream:"), 2);
}
