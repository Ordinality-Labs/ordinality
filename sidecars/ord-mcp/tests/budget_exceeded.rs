//! Integration test verifying `ord-mcp` returns structured `budget_exceeded` errors
//! with recovery guidance when a subprocess exceeds `max_stdout_bytes`.

#[allow(dead_code)]
mod common;

use std::fs;

use ord_mcp::client::OrdClient;
use ord_mcp::server::{CapabilityPolicy, McpServer};
use serde_json::{json, Value};

use common::{init_repo_and_keys, ord_binary, parse_tool_payload, run_ord};

#[test]
fn large_ord_diff_exceeding_stdout_budget_returns_structured_budget_exceeded_error() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("budget_exceeded");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    // Create a ~64 KiB file so `ord diff --json` exceeds a 4 KiB stdout cap.
    let line = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n";
    let content = line.repeat(1000);
    fs::write(repo.join("large.txt"), &content).unwrap();

    let client = OrdClient::new(ord, repo.clone(), "10s".to_owned()).with_max_stdout_bytes(4096);
    let server = McpServer::new(client, CapabilityPolicy::default());

    struct SharedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ChannelReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        cur: std::io::Cursor<Vec<u8>>,
    }
    impl std::io::Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                let n = self.cur.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                match self.rx.recv() {
                    Ok(chunk) => self.cur = std::io::Cursor::new(chunk),
                    Err(_) => return Ok(0),
                }
            }
        }
    }

    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let output_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = SharedWriter(std::sync::Arc::clone(&output_buf));
    let reader = std::io::BufReader::new(ChannelReader {
        rx,
        cur: std::io::Cursor::new(Vec::new()),
    });

    let server_handle = std::thread::spawn(move || server.run(reader, writer));

    for msg in [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "ord_diff", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ord_diff", "arguments": { "stat": true } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "ord_context", "arguments": { "max_bytes": 2048 } }
        }),
    ] {
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        tx.send(line.into_bytes()).unwrap();
    }

    // Wait until all 4 JSON-RPC responses (ids 1, 2, 3, 4) have been written.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let count = {
            let bytes = output_buf.lock().unwrap();
            bytes.iter().filter(|&&b| b == b'\n').count()
        };
        if count >= 4 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for MCP responses"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(tx);
    server_handle.join().unwrap().expect("server run");

    let output = output_buf.lock().unwrap().clone();
    let responses: Vec<Value> = String::from_utf8(output)
        .expect("utf8 output")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json-rpc response"))
        .collect();

    let diff_resp = responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("ord_diff response");
    let (payload, is_error) = parse_tool_payload(diff_resp);
    assert!(is_error, "expected budget_exceeded error, got: {payload}");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"]["kind"], "budget_exceeded");
    let hint = payload["error"]["hint"]
        .as_str()
        .expect("budget_exceeded must include recovery hint");
    assert!(
        hint.contains("ord_context") && hint.contains("stat"),
        "expected recovery hint to advise ord_context and stat: true, got: {hint}"
    );

    let stat_resp = responses
        .iter()
        .find(|r| r["id"] == 3)
        .expect("ord_diff stat response");
    let (stat_payload, stat_err) = parse_tool_payload(stat_resp);
    assert!(!stat_err, "expected stat: true to succeed: {stat_payload}");
    assert_eq!(stat_payload["ok"], true);

    let ctx_resp = responses
        .iter()
        .find(|r| r["id"] == 4)
        .expect("ord_context response");
    let (ctx_payload, ctx_err) = parse_tool_payload(ctx_resp);
    assert!(!ctx_err, "expected ord_context to succeed: {ctx_payload}");
    assert_eq!(ctx_payload["ok"], true);
    assert!(
        ctx_payload["data"]["budget"]["used_bytes"]
            .as_u64()
            .unwrap()
            <= 2048
    );

    let _ = fs::remove_dir_all(&base);
}
