//! Reproducible CLI and MCP latency benchmark comparing baseline
//! `ord workspace list --status --json` against O(1) `ord workspace resolve <NAME> --json`
//! and end-to-end `ord_status` with `workspace: "ws-01"` across 1, 16, and 64 sibling
//! workspaces populated with files.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use serde_json::{json, Value};

const FILES_PER_WORKSPACE: usize = 50;
const ITERATIONS: usize = 15;
const WORKSPACE_COUNTS: &[usize] = &[1, 16, 64];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-mcp is two levels below repo root")
        .to_path_buf()
}

fn ord_binary() -> PathBuf {
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let path = repo_root().join("target").join("debug").join(exe_name);
    assert!(
        path.is_file(),
        "expected ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        path.display()
    );
    path
}

fn ord_mcp_binary() -> PathBuf {
    let exe_name = if cfg!(windows) {
        "ord-mcp.exe"
    } else {
        "ord-mcp"
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("debug")
        .join(exe_name);
    assert!(
        path.is_file(),
        "expected ord-mcp binary at {} (run `cargo build --manifest-path sidecars/ord-mcp/Cargo.toml --locked --bin ord-mcp`)",
        path.display()
    );
    path
}

fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) {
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
}

fn populate_files(dir: &Path, prefix: &str) {
    let sub = dir.join("src");
    fs::create_dir_all(&sub).expect("create src dir");
    for i in 0..FILES_PER_WORKSPACE {
        fs::write(
            sub.join(format!("{prefix}_{i:03}.txt")),
            format!("workspace file {prefix} #{i}\n"),
        )
        .expect("write file");
    }
}

fn percentile_ms(samples_ms: &[f64], pct: f64) -> f64 {
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(f64::total_cmp);
    let idx = ((pct / 100.0) * (sorted.len().saturating_sub(1) as f64)).round() as usize;
    sorted[idx.min(sorted.len().saturating_sub(1))]
}

fn bench_cli(ord: &Path, repo: &Path, key_dir: &Path, args: &[&str]) -> (f64, f64) {
    // Warmup
    run_ord(ord, repo, key_dir, args);
    let mut samples = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let start = Instant::now();
        run_ord(ord, repo, key_dir, args);
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    (percentile_ms(&samples, 50.0), percentile_ms(&samples, 95.0))
}

fn bench_mcp_status(ord: &Path, ord_mcp: &Path, repo: &Path, key_dir: &Path) -> (f64, f64) {
    let mut child = Command::new(ord_mcp)
        .arg("--repo")
        .arg(repo)
        .arg("--ord-bin")
        .arg(ord)
        .arg("--lock-timeout")
        .arg("5s")
        .env("PQVCS_KEY_DIR", key_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ord-mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    let mut call_once = |id: usize| -> f64 {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "ord_status", "arguments": { "workspace": "ws-01" } }
        });
        let line = serde_json::to_string(&req).expect("serialize");
        let start = Instant::now();
        writeln!(stdin, "{line}").expect("write stdin");
        stdin.flush().expect("flush stdin");
        let mut resp_line = String::new();
        let n = stdout.read_line(&mut resp_line).expect("read stdout");
        assert!(n > 0, "unexpected EOF from ord-mcp");
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let resp: Value = serde_json::from_str(resp_line.trim()).expect("valid json-rpc");
        assert_eq!(resp["id"], id);
        assert_eq!(resp["result"]["isError"], Value::Bool(false));
        elapsed_ms
    };

    // Warmup
    let _ = call_once(0);
    let mut samples = Vec::with_capacity(ITERATIONS);
    for i in 1..=ITERATIONS {
        samples.push(call_once(i));
    }

    drop(stdin);
    let status = child.wait().expect("wait ord-mcp");
    assert!(status.success(), "ord-mcp exited abnormally");

    (percentile_ms(&samples, 50.0), percentile_ms(&samples, 95.0))
}

fn main() {
    let ord = ord_binary();
    let ord_mcp = ord_mcp_binary();
    let base = std::env::temp_dir().join(format!("ord-ws-resolve-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo");
    fs::create_dir_all(&key_dir).expect("create keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod keys");
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    populate_files(&repo, "base");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    println!(
        "| Workspaces | Baseline `workspace list --status` median / p95 (ms) | Post-fix `workspace resolve ws-01` median / p95 (ms) | Post-fix MCP `ord_status(ws-01)` median / p95 (ms) |"
    );
    println!("|---:|---:|---:|---:|");

    let mut created = 0usize;
    for &target_count in WORKSPACE_COUNTS {
        while created < target_count {
            created += 1;
            let name = format!("ws-{created:02}");
            let ws_dir = base.join(&name);
            run_ord(
                &ord,
                &repo,
                &key_dir,
                &[
                    "workspace",
                    "add",
                    "--name",
                    &name,
                    ws_dir.to_str().expect("utf8"),
                ],
            );
            populate_files(&ws_dir, &name);
        }

        let (base_p50, base_p95) = bench_cli(
            &ord,
            &repo,
            &key_dir,
            &["workspace", "list", "--status", "--json"],
        );
        let (res_p50, res_p95) = bench_cli(
            &ord,
            &repo,
            &key_dir,
            &["workspace", "resolve", "ws-01", "--json"],
        );
        let (mcp_p50, mcp_p95) = bench_mcp_status(&ord, &ord_mcp, &repo, &key_dir);

        println!(
            "| {target_count} | {base_p50:.2} / {base_p95:.2} | {res_p50:.2} / {res_p95:.2} | {mcp_p50:.2} / {mcp_p95:.2} |"
        );
    }

    let _ = fs::remove_dir_all(&base);
}
