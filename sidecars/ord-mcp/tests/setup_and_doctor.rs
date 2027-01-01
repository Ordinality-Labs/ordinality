//! End-to-end CLI tests for `ord-mcp setup`, `ord-mcp doctor`, and bare `ord-mcp --version`.

#[allow(dead_code)]
mod common;

use std::fs;
use std::process::Command;

use serde_json::Value;

use common::{init_repo_and_keys, ord_binary, ord_mcp_binary, run_ord, unique_temp_dir};

#[test]
fn setup_dry_run_json_produces_valid_diffs_for_all_six_clients() {
    let dir = unique_temp_dir("setup-cli");
    let mcp_bin = ord_mcp_binary();

    for (client, expected_format) in [
        ("claude-code", "json"),
        ("codex", "toml"),
        ("cursor", "json"),
        ("vscode", "json"),
        ("windsurf", "json"),
        ("claude-desktop", "json"),
    ] {
        let cfg_path = dir.join(format!("{client}.{expected_format}"));
        let out = Command::new(&mcp_bin)
            .args([
                "setup",
                client,
                "--dry-run",
                "--json",
                "--config-path",
                cfg_path.to_str().unwrap(),
            ])
            .output()
            .expect("run ord-mcp setup");
        assert!(
            out.status.success(),
            "ord-mcp setup {client} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !cfg_path.exists(),
            "--dry-run must not write config file for {client}"
        );

        let parsed: Value =
            serde_json::from_slice(&out.stdout).expect("valid JSON envelope from setup");
        assert_eq!(parsed["schema"], "ordinality.mcp.v1");
        assert_eq!(parsed["command"], "setup");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["client"], client);
        assert_eq!(parsed["data"]["format"], expected_format);
        assert_eq!(parsed["data"]["dry_run"], true);
        assert_eq!(parsed["data"]["wrote"], false);
        assert_eq!(parsed["data"]["changed"], true);

        let diff = parsed["data"]["diff"].as_str().expect("diff string");
        assert!(
            diff.contains("--- a/"),
            "missing unified diff header: {diff}"
        );
        assert!(
            diff.contains("+++ b/"),
            "missing unified diff header: {diff}"
        );
        assert!(
            diff.contains("ord-mcp"),
            "diff should include ord-mcp: {diff}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn setup_print_and_write_merge_configs_cleanly() {
    let dir = unique_temp_dir("setup-write");
    let mcp_bin = ord_mcp_binary();

    // --print outputs valid VS Code JSON snippet without writing
    let vscode_cfg = dir.join(".vscode").join("mcp.json");
    let print_out = Command::new(&mcp_bin)
        .args([
            "setup",
            "vscode",
            "--print",
            "--read-only",
            "--config-path",
            vscode_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run ord-mcp setup --print");
    assert!(print_out.status.success());
    assert!(!vscode_cfg.exists());
    let snippet: Value =
        serde_json::from_slice(&print_out.stdout).expect("valid JSON snippet from --print");
    assert_eq!(snippet["servers"]["ordinality"]["type"], "stdio");
    assert_eq!(snippet["servers"]["ordinality"]["command"], "ord-mcp");
    assert_eq!(snippet["servers"]["ordinality"]["args"][0], "--read-only");

    // Actual write creates parent directories and writes valid JSON
    let write_out = Command::new(&mcp_bin)
        .args([
            "setup",
            "vscode",
            "--scope",
            "project",
            "--config-path",
            vscode_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run ord-mcp setup write");
    assert!(write_out.status.success());
    let on_disk: Value =
        serde_json::from_str(&fs::read_to_string(&vscode_cfg).unwrap()).expect("valid JSON");
    assert_eq!(on_disk["servers"]["ordinality"]["type"], "stdio");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_verifies_ord_binary_repo_access_and_mcp_handshake() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("doctor-e2e");
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);

    let mcp_bin = ord_mcp_binary();
    let out = Command::new(&mcp_bin)
        .args([
            "doctor",
            "--repo",
            repo.to_str().unwrap(),
            "--ord-bin",
            ord.to_str().unwrap(),
            "--json",
        ])
        .env("PQVCS_KEY_DIR", &key_dir)
        .output()
        .expect("run ord-mcp doctor");
    assert!(
        out.status.success(),
        "ord-mcp doctor failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope from doctor");
    assert_eq!(parsed["schema"], "ordinality.mcp.v1");
    assert_eq!(parsed["command"], "doctor");
    assert_eq!(parsed["ok"], true);
    let checks = parsed["data"]["checks"].as_array().expect("checks array");
    assert_eq!(checks.len(), 3);
    for check in checks {
        assert_eq!(check["ok"], true, "expected check to pass: {check}");
    }

    // Bare --version --json remains unchanged
    let ver_out = Command::new(&mcp_bin)
        .args(["--version", "--json"])
        .output()
        .expect("run ord-mcp --version --json");
    assert!(ver_out.status.success());
    let ver: Value = serde_json::from_slice(&ver_out.stdout).expect("valid version JSON");
    assert_eq!(ver["schema"], "ordinality.mcp.v1");
    assert_eq!(ver["command"], "version");
    assert_eq!(ver["ok"], true);
    assert_eq!(ver["data"]["product"], "ord-mcp");

    let _ = fs::remove_dir_all(&base);
}
