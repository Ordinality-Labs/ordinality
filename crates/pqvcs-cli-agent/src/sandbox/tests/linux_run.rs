use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::{KeyPair, Profile};

use super::super::{probe_sandbox_backend, spawn_sandboxed, SandboxBackend, SandboxConfig};
use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};

struct SocketFileGuard(Option<PathBuf>);

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[test]
fn linux_sandbox_isolates_run_with_private_tmpfs_and_blocks_host_unix_sockets() {
    let Ok(backend) = probe_sandbox_backend(SandboxMode::Strict, NetworkPolicy::Off) else {
        // CI containers may block unprivileged CLONE_NEWUSER via seccomp.
        return;
    };
    let Some(python) = crate::executable::find_on_path(OsStr::new("python3")) else {
        return;
    };

    // Try binding an inert host AF_UNIX socket under `/run/user/<uid>` or `/run`.
    let uid = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    let pid = std::process::id();
    let mut candidate_sock_paths = Vec::new();
    if let Some(uid) = uid {
        candidate_sock_paths.push(PathBuf::from(format!(
            "/run/user/{uid}/ord-run-iso-{pid}.sock"
        )));
    }
    candidate_sock_paths.push(PathBuf::from(format!("/run/ord-run-iso-{pid}.sock")));

    let mut host_sock_path: Option<PathBuf> = None;
    let mut host_listener: Option<UnixListener> = None;
    for path in &candidate_sock_paths {
        let _ = std::fs::remove_file(path);
        if let Ok(listener) = UnixListener::bind(path) {
            listener.set_nonblocking(true).unwrap();
            host_sock_path = Some(path.clone());
            host_listener = Some(listener);
            break;
        }
    }
    let _sock_guard = SocketFileGuard(host_sock_path.clone());

    let sock_hit = Arc::new(AtomicBool::new(false));
    let sock_stop = Arc::new(AtomicBool::new(false));
    let listener_thread = host_listener.map(|listener| {
        let hit_bg = Arc::clone(&sock_hit);
        let stop_bg = Arc::clone(&sock_stop);
        thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok(_) => {
                        hit_bg.store(true, Ordering::SeqCst);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        })
    });

    let base = std::env::temp_dir().join(format!("ord-run-iso-test-{pid}"));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    let repo_dir = workspace.join(".ord");
    let key_store = base.join("keys");
    let temp_dir = base.join("tmp");
    for d in [&repo_dir, &key_store, &temp_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    let host_sock_arg = host_sock_path
        .as_deref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let py_script = r#"
import errno, os, socket, sys

sock_path = sys.argv[1]

assert os.path.isdir("/run"), "/run must exist as a directory"
entries = set(os.listdir("/run"))
# On NixOS `/run/current-system` may be narrowly mounted read-only; no other
# host `/run` entries (sockets, systemd, dbus, udev, user) may be visible.
allowed = {"current-system"} if os.path.isdir("/run/current-system") else set()
unexpected = entries - allowed
assert not unexpected, f"unexpected host /run entries visible in sandbox: {sorted(unexpected)}"

if sock_path:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
    except FileNotFoundError as exc:
        assert exc.errno == errno.ENOENT, f"expected ENOENT, got {exc!r}"
    except OSError as exc:
        sys.stderr.write(f"expected ENOENT connecting to {sock_path}, got {exc!r}\n")
        sys.exit(20)
    else:
        s.close()
        sys.stderr.write(f"ERROR: AF_UNIX connect to host {sock_path} succeeded!\n")
        sys.exit(21)
    finally:
        s.close()
"#;

    let mut backends = vec![backend];
    if backend != SandboxBackend::LinuxBwrap
        && super::super::linux_bwrap::probe_bwrap(NetworkPolicy::Off)
    {
        backends.push(SandboxBackend::LinuxBwrap);
    }

    for active_backend in backends {
        for mode in [SandboxMode::Strict, SandboxMode::Workspace] {
            let cfg = SandboxConfig {
                mode,
                network: NetworkPolicy::Off,
                network_allowlist: Vec::new(),
                workspace_root: workspace.clone(),
                repo_dir: repo_dir.clone(),
                git_dir: None,
                key_store_dir: key_store.clone(),
                deny_paths: Vec::new(),
                allow_read: Vec::new(),
                allow_write: Vec::new(),
                allow_env: Vec::new(),
                temp_dir: temp_dir.clone(),
                budget: BlastRadiusBudget::default(),
            };
            let run = [0x5Au8; 16];
            let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
            let mut sandboxed = spawn_sandboxed(
                python.as_os_str(),
                &[
                    OsString::from("-c"),
                    OsString::from(py_script),
                    OsString::from(&host_sock_arg),
                ],
                &run,
                secret,
                ScopeViolationAction::Revert,
                Some(workspace.as_path()),
                &cfg,
                active_backend,
            )
            .unwrap_or_else(|e| {
                panic!("spawn_sandboxed failed for {active_backend:?} / {mode:?}: {e}")
            });
            let status = sandboxed.wait().unwrap();
            assert!(
                status.success(),
                "/run isolation check failed for {active_backend:?} / {mode:?} (sock={:?}, host_run_exists={}): {status}",
                host_sock_path,
                Path::new("/run").is_dir()
            );
        }
    }

    sock_stop.store(true, Ordering::Relaxed);
    if let Some(handle) = listener_thread {
        let _ = handle.join();
    }
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        !sock_hit.load(Ordering::SeqCst),
        "host /run AF_UNIX listener must never receive a connection from sandbox"
    );
}
