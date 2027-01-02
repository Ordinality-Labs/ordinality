use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;

use serde_json::{json, Value};

use crate::client::OrdClient;
use crate::protocol::{RootEntry, INVALID_PARAMS};
use crate::roots::{parse_and_validate_file_uri, path_to_file_uri, RootUriError, RootsManager};
use crate::server::{CapabilityPolicy, McpServer};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("ord-mcp-roots-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn validates_file_uri_and_rejects_invalid_schemes_or_missing_dirs() {
    let dir = temp_dir("valid space");
    let uri = path_to_file_uri(&dir);
    assert!(uri.starts_with("file://"));
    assert!(uri.contains("%20"));

    let resolved = parse_and_validate_file_uri(&uri).expect("valid file URI");
    assert_eq!(resolved, fs::canonicalize(&dir).unwrap());

    // Non-file scheme rejected
    assert!(matches!(
        parse_and_validate_file_uri("https://example.com/repo"),
        Err(RootUriError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        parse_and_validate_file_uri("/tmp/not-a-uri"),
        Err(RootUriError::UnsupportedScheme(_))
    ));

    // Remote host rejected
    assert!(matches!(
        parse_and_validate_file_uri("file://evil.example/etc"),
        Err(RootUriError::UnsupportedHost(_))
    ));

    // Missing directory rejected
    let missing = dir.join("does-not-exist");
    let missing_uri = path_to_file_uri(&missing);
    assert!(matches!(
        parse_and_validate_file_uri(&missing_uri),
        Err(RootUriError::NotFound { .. })
    ));

    // File (non-directory) rejected
    let file_path = dir.join("file.txt");
    fs::write(&file_path, "hi").unwrap();
    let file_uri = path_to_file_uri(&file_path);
    assert!(matches!(
        parse_and_validate_file_uri(&file_uri),
        Err(RootUriError::NotDirectory(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolves_precedence_and_multi_root_error() {
    let repo_a = temp_dir("repo-a");
    let repo_b = temp_dir("repo-b");
    let explicit = temp_dir("explicit");
    let fallback = temp_dir("fallback");

    let uri_a = path_to_file_uri(&repo_a);
    let uri_b = path_to_file_uri(&repo_b);
    let canon_a = fs::canonicalize(&repo_a).unwrap();
    let canon_b = fs::canonicalize(&repo_b).unwrap();

    let mgr = RootsManager::new();
    // No roots -> fallback
    let res = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap();
    assert_eq!(res, fallback);

    // Single discovered root
    let g1 = mgr.begin_refresh();
    mgr.apply_roots_response(
        g1,
        vec![RootEntry {
            uri: uri_a.clone(),
            name: Some("repo-a".to_owned()),
        }],
    );
    let res = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap();
    assert_eq!(res, canon_a);

    // Explicit --repo beats single discovered root and per-call root
    let res = mgr
        .resolve_target_repo(Some(&explicit), Some(&uri_b), &fallback, "status")
        .unwrap();
    assert_eq!(res, explicit);

    // Multi-root without per-call root returns structured ambiguous_root error
    let g2 = mgr.begin_refresh();
    mgr.apply_roots_response(
        g2,
        vec![
            RootEntry {
                uri: uri_a.clone(),
                name: Some("repo-a".to_owned()),
            },
            RootEntry {
                uri: uri_b.clone(),
                name: Some("repo-b".to_owned()),
            },
        ],
    );
    let err = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap_err();
    assert_eq!(err.kind(), "ambiguous_root");
    assert!(err.message().contains(&uri_a));
    assert!(err.message().contains(&uri_b));
    let roots_list = err
        .details()
        .and_then(|d| d.get("roots"))
        .and_then(|v| v.as_array())
        .expect("structured roots list");
    assert_eq!(roots_list.len(), 2);

    // Multi-root WITH per-call root resolves to the selected repo
    let res = mgr
        .resolve_target_repo(None, Some(&uri_b), &fallback, "status")
        .unwrap();
    assert_eq!(res, canon_b);

    // Invalid per-call root rejected
    let err = mgr
        .resolve_target_repo(None, Some("http://bad"), &fallback, "status")
        .unwrap_err();
    assert_eq!(err.kind(), "invalid_root");

    for p in [repo_a, repo_b, explicit, fallback] {
        let _ = fs::remove_dir_all(Path::new(&p));
    }
}

#[test]
fn enforces_discovered_root_containment_and_rejects_sibling_prefix_and_empty_roots() {
    let base = temp_dir("containment");
    let allowed = base.join("repo");
    let allowed_sub = allowed.join("nested").join("subdir");
    let sibling_prefix = base.join("repo-secret");
    let outside = base.join("outside");
    let fallback = base.join("fallback");
    let explicit = base.join("explicit");
    for d in [
        &allowed_sub,
        &sibling_prefix,
        &outside,
        &fallback,
        &explicit,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let allowed_uri = path_to_file_uri(&allowed);
    let sub_uri = path_to_file_uri(&allowed_sub);
    let sibling_uri = path_to_file_uri(&sibling_prefix);
    let outside_uri = path_to_file_uri(&outside);

    let canon_allowed = fs::canonicalize(&allowed).unwrap();
    let canon_sub = fs::canonicalize(&allowed_sub).unwrap();

    let mgr = RootsManager::new();
    mgr.set_client_supports_roots(true);

    // Empty discovered root set rejects per-call root
    let g0 = mgr.begin_refresh();
    mgr.apply_roots_response(g0, vec![]);
    let err = mgr
        .resolve_target_repo(None, Some(&allowed_uri), &fallback, "ord_status")
        .unwrap_err();
    assert_eq!(err.kind(), "root_not_allowed");
    assert_eq!(
        err.details()
            .and_then(|d| d.get("allowed_roots"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // Authorize `allowed`
    let g1 = mgr.begin_refresh();
    mgr.apply_roots_response(
        g1,
        vec![RootEntry {
            uri: allowed_uri.clone(),
            name: Some("repo".to_owned()),
        }],
    );

    // Exact discovered root succeeds
    let res = mgr
        .resolve_target_repo(None, Some(&allowed_uri), &fallback, "ord_status")
        .unwrap();
    assert_eq!(res, canon_allowed);

    // Subdirectory of discovered root succeeds
    let res = mgr
        .resolve_target_repo(None, Some(&sub_uri), &fallback, "ord_status")
        .unwrap();
    assert_eq!(res, canon_sub);

    // Sibling-prefix directory (`/tmp/.../repo-secret` vs `/tmp/.../repo`) is rejected
    let err = mgr
        .resolve_target_repo(None, Some(&sibling_uri), &fallback, "ord_status")
        .unwrap_err();
    assert_eq!(err.kind(), "root_not_allowed");
    assert!(err.message().contains(&allowed_uri));
    let listed = err
        .details()
        .and_then(|d| d.get("allowed_roots"))
        .and_then(Value::as_array)
        .expect("allowed_roots array");
    assert_eq!(listed, &vec![Value::String(allowed_uri.clone())]);

    // Arbitrary outside directory is rejected
    let err = mgr
        .resolve_target_repo(None, Some(&outside_uri), &fallback, "ord_file_show")
        .unwrap_err();
    assert_eq!(err.kind(), "root_not_allowed");
    assert!(err.message().contains(&allowed_uri));

    // Symlink inside allowed root pointing outside is rejected after canonicalization
    #[cfg(unix)]
    {
        let escape_link = allowed.join("escape-link");
        std::os::unix::fs::symlink(&outside, &escape_link).unwrap();
        let link_uri = path_to_file_uri(&escape_link);
        let err = mgr
            .resolve_target_repo(None, Some(&link_uri), &fallback, "ord_file_show")
            .unwrap_err();
        assert_eq!(err.kind(), "root_not_allowed");
    }

    // Explicit `--repo` still takes precedence over per-call root and discovered roots
    let res = mgr
        .resolve_target_repo(Some(&explicit), Some(&outside_uri), &fallback, "ord_status")
        .unwrap();
    assert_eq!(res, explicit);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn confines_per_call_root_to_fallback_dir_when_client_does_not_support_roots() {
    let base = temp_dir("fallback-confinement");
    let fallback = base.join("work");
    let fallback_sub = fallback.join("nested");
    let sibling_prefix = base.join("work-secret");
    let outside = base.join("elsewhere");
    for d in [&fallback_sub, &sibling_prefix, &outside] {
        fs::create_dir_all(d).unwrap();
    }

    let fallback_uri = path_to_file_uri(&fallback);
    let sub_uri = path_to_file_uri(&fallback_sub);
    let sibling_uri = path_to_file_uri(&sibling_prefix);
    let outside_uri = path_to_file_uri(&outside);

    let canon_fallback = fs::canonicalize(&fallback).unwrap();
    let canon_sub = fs::canonicalize(&fallback_sub).unwrap();

    let mgr = RootsManager::new();
    assert!(!mgr.client_supports_roots());

    // Exact fallback_dir succeeds
    let res = mgr
        .resolve_target_repo(None, Some(&fallback_uri), &fallback, "ord_status")
        .unwrap();
    assert_eq!(res, canon_fallback);

    // Subdirectory of fallback_dir succeeds
    let res = mgr
        .resolve_target_repo(None, Some(&sub_uri), &fallback, "ord_status")
        .unwrap();
    assert_eq!(res, canon_sub);

    // Sibling-prefix directory is rejected
    let err = mgr
        .resolve_target_repo(None, Some(&sibling_uri), &fallback, "ord_status")
        .unwrap_err();
    assert_eq!(err.kind(), "root_not_allowed");
    let expected_fallback_uri = path_to_file_uri(&canon_fallback);
    assert!(err.message().contains(&expected_fallback_uri));

    // Arbitrary outside directory is rejected
    let err = mgr
        .resolve_target_repo(None, Some(&outside_uri), &fallback, "resources/read")
        .unwrap_err();
    assert_eq!(err.kind(), "root_not_allowed");

    let _ = fs::remove_dir_all(&base);
}

struct ChannelReader {
    rx: mpsc::Receiver<String>,
    buf: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<String>) -> Self {
        Self {
            rx,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let slice = self.fill_buf()?;
        let n = slice.len().min(out.len());
        out[..n].copy_from_slice(&slice[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for ChannelReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(line) => {
                    self.buf = line.into_bytes();
                    self.pos = 0;
                }
                Err(_) => {
                    self.buf.clear();
                    self.pos = 0;
                }
            }
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<String>,
    pending: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<String>) -> Self {
        Self {
            tx,
            pending: Vec::new(),
        }
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line).into_owned();
            let _ = self.tx.send(text);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stdio_rejects_out_of_root_tool_call_and_resource_read_without_spawning_ord() {
    let base = temp_dir("stdio-containment");
    let allowed_repo = base.join("allowed-repo");
    let outside_repo = base.join("outside-repo");
    let fallback = base.join("fallback");
    for d in [&allowed_repo, &outside_repo, &fallback] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(outside_repo.join("canary.txt"), "secret-canary\n").unwrap();

    let allowed_uri = path_to_file_uri(&allowed_repo);
    let outside_uri = path_to_file_uri(&outside_repo);

    // Point OrdClient at a nonexistent binary so any accidental spawn fails with `spawn_failed`
    // rather than `root_not_allowed`.
    let client = OrdClient::new(
        std::path::PathBuf::from("/nonexistent/ord-binary-must-not-run"),
        fallback.clone(),
        "5s".to_owned(),
    );
    let server = McpServer::new(client, CapabilityPolicy::default());

    let (in_tx, in_rx) = mpsc::channel::<String>();
    let (out_tx, out_rx) = mpsc::channel::<String>();

    let server_thread = thread::spawn(move || {
        server
            .run(ChannelReader::new(in_rx), ChannelWriter::new(out_tx))
            .expect("server run");
    });

    let send = |msg: &Value| {
        in_tx
            .send(format!("{}\n", serde_json::to_string(msg).unwrap()))
            .unwrap();
    };
    let recv = || -> Value {
        let line = out_rx.recv().expect("server frame");
        serde_json::from_str(line.trim()).expect("valid JSON-RPC frame")
    };

    // 1. Initialize with roots capability
    send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": { "roots": { "listChanged": true } },
            "clientInfo": { "name": "verifier", "version": "0.1.0" }
        }
    }));
    let init_resp = recv();
    assert_eq!(init_resp["id"], 1);

    // 2. Send notifications/initialized and answer roots/list with only `allowed_repo`
    send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));
    let roots_req = recv();
    assert_eq!(roots_req["method"], "roots/list");
    send(&json!({
        "jsonrpc": "2.0",
        "id": roots_req["id"],
        "result": {
            "roots": [{ "uri": allowed_uri, "name": "allowed-repo" }]
        }
    }));

    // 3. Call ord_file_show targeting outside_repo -> rejected with isError: true & root_not_allowed
    send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ord_file_show",
            "arguments": {
                "path": "canary.txt",
                "root": outside_uri
            }
        }
    }));
    let tool_resp = recv();
    assert_eq!(tool_resp["id"], 2);
    assert_eq!(tool_resp["result"]["isError"], true);
    let text = tool_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error text");
    assert!(!text.contains("secret-canary"));
    let payload: Value = serde_json::from_str(text).expect("structured error JSON");
    assert_eq!(payload["error"]["kind"], "root_not_allowed");
    assert_eq!(
        tool_resp["result"]["structuredContent"]["error"]["kind"],
        "root_not_allowed"
    );

    // 4. Call resources/read targeting outside_repo -> rejected with INVALID_PARAMS & root_not_allowed
    send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": {
            "uri": "ord://status",
            "root": outside_uri
        }
    }));
    let res_resp = recv();
    assert_eq!(res_resp["id"], 3);
    assert_eq!(res_resp["error"]["code"], INVALID_PARAMS);
    assert_eq!(res_resp["error"]["data"]["kind"], "root_not_allowed");

    drop(in_tx);
    server_thread.join().expect("server thread join");
    let _ = fs::remove_dir_all(&base);
}
