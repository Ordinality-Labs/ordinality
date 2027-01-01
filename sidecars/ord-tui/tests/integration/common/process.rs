//! CLI invocation, temporary repository fixture, and process helpers for `ord-tui` tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

use ord_tui::client::OrdClient;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn ord_binary() -> PathBuf {
    if let Ok(path) = std::env::var("ORD_BIN")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-tui is two levels below repo root");
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let debug_bin = repo_root.join("target").join("debug").join(exe_name);
    assert!(
        debug_bin.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        debug_bin.display()
    );
    debug_bin
}

/// On Ubuntu 24.04 GitHub Actions runners (`CI` set), AppArmor restricts
/// unprivileged user namespaces by default, which causes Linux `ord agent`
/// sandboxing to fail with `EACCES`. Best-effort disable that restriction
/// before invoking `ord agent`.
pub fn ensure_ci_linux_userns_for_agent() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("CI").is_some()
        && std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .is_some_and(|v| v.trim() != "0")
    {
        let _ = std::process::Command::new("sudo")
            .args([
                "-n",
                "sysctl",
                "-w",
                "kernel.apparmor_restrict_unprivileged_userns=0",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

pub fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) -> String {
    if args.first() == Some(&"agent") {
        ensure_ci_linux_userns_for_agent();
    }
    let out = Command::new(ord)
        .current_dir(cwd)
        .env("ORD_KEY_DIR", key_dir)
        .env("PQVCS_KEY_DIR", key_dir)
        .args(args)
        .output()
        .expect("spawn ord");
    assert!(
        out.status.success(),
        "ord {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn init_repo_and_keys(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("ord-tui-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 700 key_dir");
    }
    (base, repo, key_dir)
}

pub fn setup_repo(name: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys(name);
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    (ord, base, repo, key_dir)
}

pub fn setup_repo_with_initial_commit(
    name: &str,
    filename: &str,
    content: &str,
    message: &str,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let (ord, base, repo, key_dir) = setup_repo(name);
    fs::write(repo.join(filename), content).expect("write initial fixture file");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", message]);
    (ord, base, repo, key_dir)
}

pub fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-unit-test"),
        "5s".to_owned(),
    )
}

#[cfg(unix)]
pub fn write_executable(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content).expect("write stub script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod stub script");
}

#[cfg(unix)]
pub fn wait_for_pid_file(path: &Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pid file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
pub fn is_process_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
