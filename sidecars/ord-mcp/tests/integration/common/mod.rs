//! Shared harness utilities for `ord-mcp` stdio integration tests.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ord-mcp-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

pub fn ord_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-mcp is two levels below repo root");
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let debug_bin = repo_root.join("target").join("debug").join(exe_name);
    assert!(
        debug_bin.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        debug_bin.display()
    );
    debug_bin
}

pub fn ord_mcp_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ord-mcp"))
}

pub fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) -> String {
    #[cfg(target_os = "linux")]
    if args.first() == Some(&"agent")
        && std::env::var_os("CI").is_some()
        && fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .is_some_and(|v| v.trim() != "0")
    {
        let _ = Command::new("sudo")
            .args([
                "-n",
                "sysctl",
                "-w",
                "kernel.apparmor_restrict_unprivileged_userns=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let out = Command::new(ord)
        .current_dir(cwd)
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
    let base = unique_temp_dir(label);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (base, repo, key_dir)
}

pub struct McpSession {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpSession {
    #[allow(dead_code)]
    pub fn spawn(ord_bin: &Path, repo_dir: &Path, extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_with_args(ord_bin, repo_dir, &[], extra_env)
    }

    #[allow(dead_code)]
    pub fn spawn_full(ord_bin: &Path, repo_dir: &Path, extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_with_args(ord_bin, repo_dir, &["--toolset", "full"], extra_env)
    }

    pub fn spawn_with_args(
        ord_bin: &Path,
        repo_dir: &Path,
        extra_args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Self {
        let mut cmd = Command::new(ord_mcp_binary());
        cmd.arg("--repo")
            .arg(repo_dir)
            .arg("--ord-bin")
            .arg(ord_bin)
            .arg("--lock-timeout")
            .arg("5s")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn ord-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    pub fn send(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).expect("serialize request");
        let stdin = self.stdin.as_mut().expect("stdin still open");
        writeln!(stdin, "{line}").expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    pub fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout");
        assert!(n > 0, "unexpected EOF from ord-mcp stdout");
        serde_json::from_str(line.trim()).expect("valid JSON-RPC frame on stdout")
    }

    pub fn call_tool(&mut self, id: i64, name: &str, args: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }));
        let resp = self.recv();
        assert_eq!(resp["id"], id);
        resp
    }

    pub fn close_and_wait(mut self) -> (std::process::ExitStatus, String) {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait ord-mcp");
        let mut stderr_str = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            use std::io::Read;
            let _ = stderr.read_to_string(&mut stderr_str);
        }
        (status, stderr_str)
    }
}

pub fn parse_tool_payload(resp: &Value) -> (Value, bool) {
    let result = resp.get("result").expect("JSON-RPC result");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("text content in tool result");
    let parsed: Value = serde_json::from_str(text).expect("structured JSON inside tool text");
    (parsed, is_error)
}
